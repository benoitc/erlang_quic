%%% -*- erlang -*-
%%%
%%% What a server's HTTP/3 connection does with peer input that the
%%% specifications make a connection error: the owner hears the error code
%%% and the connection closes with it.

-module(quic_h3_connection_error_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").
-include("quic_h3.hrl").

setup() ->
    meck:new(quic, [passthrough]),
    meck:expect(quic, set_owner_sync, fun(_, _) -> ok end),
    meck:expect(quic, close, fun(_) -> ok end),
    meck:expect(quic, close, fun(_, _, _) -> ok end),
    meck:expect(quic, safe_close, fun(_) -> ok end),
    meck:expect(quic, safe_close, fun(_, _, _) -> ok end),
    meck:expect(quic, datagram_max_size, fun(_) -> 0 end),
    meck:expect(quic, get_peer_transport_params, fun(_) -> {ok, #{}} end),
    Uni = counters:new(1, []),
    meck:expect(quic, open_unidirectional_stream, fun(_) ->
        counters:add(Uni, 1, 1),
        {ok, (counters:get(Uni, 1) - 1) * 4 + 3}
    end),
    meck:expect(quic, send_data, fun(_, _, _, _) -> ok end),
    meck:expect(quic, set_stream_priority, fun(_, _, _, _) -> ok end),
    meck:expect(quic, reset_stream, fun(_, _, _) -> ok end),
    meck:expect(quic, stop_sending, fun(_, _, _) -> ok end),
    ok.

teardown(_) ->
    meck:unload(quic).

%%====================================================================
%% SETTINGS (RFC 9114 Section 7.2.4)
%%====================================================================

duplicate_setting_is_a_settings_error_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{}, no_control),
        %% qpack_max_table_capacity twice
        control(Conn, Fake, <<4, 4, 1, 0, 1, 0>>),
        ?assertEqual(?H3_SETTINGS_ERROR, error_code(Conn)),
        stop(Conn, Fake)
    end}.

http2_setting_is_a_settings_error_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{}, no_control),
        %% SETTINGS_ENABLE_PUSH (0x02) has no meaning in HTTP/3
        control(Conn, Fake, <<4, 2, 2, 0>>),
        ?assertEqual(?H3_SETTINGS_ERROR, error_code(Conn)),
        stop(Conn, Fake)
    end}.

distinct_settings_are_accepted_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{}, no_control),
        control(Conn, Fake, <<4, 4, 1, 0, 6, 0>>),
        wait_state(Conn, connected, 500),
        ?assertEqual(none, error_code(Conn, 100)),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% HTTP/2 frame types (RFC 9114 Section 7.2.8)
%%====================================================================

http2_frame_on_the_control_stream_is_unexpected_test_() ->
    [
        {setup, fun setup/0, fun teardown/1, fun() ->
            {Fake, Conn} = start_server(#{}),
            Conn ! {quic, Fake, {stream_data, 2, <<Type, 0>>, false}},
            ?assertEqual(?H3_FRAME_UNEXPECTED, error_code(Conn)),
            stop(Conn, Fake)
        end}
     || Type <- [16#02, 16#06, 16#08, 16#09]
    ].

http2_frame_on_a_request_stream_is_unexpected_test_() ->
    [
        {setup, fun setup/0, fun teardown/1, fun() ->
            {Fake, Conn} = start_server(#{}),
            Conn ! {quic, Fake, {stream_data, 0, <<Type, 0>>, false}},
            ?assertEqual(?H3_FRAME_UNEXPECTED, error_code(Conn)),
            stop(Conn, Fake)
        end}
     || Type <- [16#02, 16#06, 16#08, 16#09]
    ].

%% A reserved frame type is skipped (RFC 9114 Section 7.2.9).
reserved_frame_is_ignored_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 2, <<16#21, 0>>, false}},
        Conn ! {quic, Fake, {stream_data, 0, <<16#21, 0>>, false}},
        ?assertEqual(none, error_code(Conn, 100)),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Control stream frames elsewhere (RFC 9114 Sections 7.2.3 to 7.2.7)
%%====================================================================

%% Each is refused for being on a request stream, whatever its payload,
%% and before the payload arrives.
control_frame_on_a_request_stream_is_unexpected_test_() ->
    [
        {setup, fun setup/0, fun teardown/1, fun() ->
            {Fake, Conn} = start_server(#{}),
            Conn ! {quic, Fake, {stream_data, 0, Frame, false}},
            ?assertEqual(?H3_FRAME_UNEXPECTED, error_code(Conn)),
            stop(Conn, Fake)
        end}
     || Frame <- [
            %% SETTINGS with the HTTP/2 setting 0x02
            <<4, 2, 2, 0>>,
            %% GOAWAY with a byte after its identifier
            <<7, 2, 0, 0>>,
            %% SETTINGS announcing 1 MiB, none of it sent
            <<4, 16#80, 16#10, 16#00, 16#00>>,
            <<3, 1, 0>>,
            <<16#0D, 1, 0>>,
            %% a PUSH_PROMISE, malformed or not, to a server
            <<5, 0>>
        ]
    ].

%%====================================================================
%% QPACK decoder stream (RFC 9204 Section 4.4.3)
%%====================================================================

insert_count_increment_without_inserts_is_a_decoder_stream_error_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 10, <<3>>, false}},
        Conn ! {quic, Fake, {stream_data, 10, quic_qpack:encode_insert_count_increment(1), false}},
        ?assertEqual(?H3_QPACK_DECODER_STREAM_ERROR, error_code(Conn)),
        stop(Conn, Fake)
    end}.

%% RFC 9204 Section 4.4.1: nothing was sent on stream 0.
section_ack_with_nothing_outstanding_is_a_decoder_stream_error_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 10, <<3>>, false}},
        Conn ! {quic, Fake, {stream_data, 10, quic_qpack:encode_section_ack(0), false}},
        ?assertEqual(?H3_QPACK_DECODER_STREAM_ERROR, error_code(Conn)),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% QPACK field sections (RFC 9204 Section 4.5.1.1)
%%====================================================================

%% With 128 bytes of table advertised, an Encoded Required Insert Count of
%% 9 is above FullRange (8): no encoder produces it.
invalid_required_insert_count_is_a_decompression_failure_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{settings => #{qpack_max_table_capacity => 128}}),
        Conn ! {quic, Fake, {stream_data, 0, request_headers(<<9, 0>>), true}},
        ?assertEqual(?H3_QPACK_DECOMPRESSION_FAILED, error_code(Conn)),
        stop(Conn, Fake)
    end}.

static_field_section_is_accepted_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(#{settings => #{qpack_max_table_capacity => 128}}),
        Conn ! {quic, Fake, {stream_data, 0, request_headers(<<0, 0>>), true}},
        receive
            {quic_h3, Conn, {request, 0, <<"GET">>, <<"/">>, _}} -> ok
        after 1000 -> error(no_request)
        end,
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Helpers
%%====================================================================

start_server(Opts) ->
    start_server(Opts, control).

start_server(Opts, Control) ->
    Fake = spawn(fun fake_quic_loop/0),
    {ok, Conn} = gen_statem:start(
        quic_h3_connection, {server, Fake, Opts, self()}, []
    ),
    Conn ! {quic, Fake, {connected, #{}}},
    wait_state(Conn, h3_connecting, 500),
    case Control of
        control ->
            control(Conn, Fake, quic_h3_frame:encode_settings(#{})),
            wait_state(Conn, connected, 500);
        no_control ->
            ok
    end,
    {Fake, Conn}.

%% The peer's control stream: its type, then Frames.
control(Conn, Fake, Frames) ->
    Type = quic_h3_frame:encode_stream_type(control),
    Conn ! {quic, Fake, {stream_data, 2, <<Type/binary, Frames/binary>>, false}}.

%% A GET request's HEADERS frame with the given field section prefix.
request_headers(Prefix) ->
    <<0, 0, Lines/binary>> = quic_qpack:encode([
        {<<":method">>, <<"GET">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"example.com">>},
        {<<":path">>, <<"/">>}
    ]),
    quic_h3_frame:encode({headers, <<Prefix/binary, Lines/binary>>}).

error_code(Conn) ->
    case error_code(Conn, 1000) of
        none -> error(no_connection_error);
        Code -> Code
    end.

error_code(Conn, Timeout) ->
    receive
        {quic_h3, Conn, {error, Code, _}} -> Code
    after Timeout -> none
    end.

wait_state(_Pid, Target, Timeout) when Timeout =< 0 ->
    error({timeout_waiting_for_state, Target});
wait_state(Pid, Target, Timeout) ->
    case sys:get_state(Pid, 1000) of
        {Target, _} ->
            ok;
        _ ->
            timer:sleep(10),
            wait_state(Pid, Target, Timeout - 10)
    end.

stop(Conn, Fake) ->
    exit(Conn, kill),
    exit(Fake, kill),
    ok.

fake_quic_loop() ->
    receive
        stop -> ok;
        _ -> fake_quic_loop()
    end.
