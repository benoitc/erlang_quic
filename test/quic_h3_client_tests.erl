%%% -*- erlang -*-
%%%
%%% An HTTP/3 client connection driven by hand: what it does with the
%%% streams and frames a server sends, and what it lets a request carry.

-module(quic_h3_client_tests).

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
    meck:expect(quic, get_peer_transport_params, fun(_) -> {ok, #{}} end),
    meck:expect(quic, has_early_keys, fun(_) -> false end),
    meck:expect(quic, datagram_max_size, fun(_) -> 0 end),
    Uni = counters:new(1, []),
    meck:expect(quic, open_unidirectional_stream, fun(_) ->
        counters:add(Uni, 1, 1),
        {ok, (counters:get(Uni, 1) - 1) * 4 + 2}
    end),
    Bidi = counters:new(1, []),
    meck:expect(quic, open_stream, fun(_) ->
        counters:add(Bidi, 1, 1),
        {ok, (counters:get(Bidi, 1) - 1) * 4}
    end),
    meck:expect(quic, send_data, fun(_, _, _, _) -> ok end),
    meck:expect(quic, set_stream_priority, fun(_, _, _, _) -> ok end),
    meck:expect(quic, reset_stream, fun(_, _, _) -> ok end),
    meck:expect(quic, stop_sending, fun(_, _, _) -> ok end),
    ok.

teardown(_) ->
    meck:unload(quic).

%%====================================================================
%% Server-initiated bidirectional streams (RFC 9114 Section 6.1)
%%====================================================================

server_bidi_stream_is_a_stream_creation_error_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_client(#{}),
        Conn ! {quic, Fake, {stream_data, 1, response_headers(200), false}},
        ?assertEqual(?H3_STREAM_CREATION_ERROR, error_code(Conn)),
        stop(Conn, Fake)
    end}.

%% A stream type handler is the extension that gives them a use.
claimed_server_bidi_stream_is_accepted_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_client(#{stream_type_handler => fun wt_claim/3}),
        Conn ! {quic, Fake, {stream_data, 1, <<16#40, 16#41, $x>>, false}},
        receive
            {quic_h3, Conn, {stream_type_open, bidi, 1, 16#41}} -> ok
        after 500 -> error(not_claimed)
        end,
        ?assertEqual(none, error_code(Conn, 100)),
        stop(Conn, Fake)
    end}.

unclaimed_server_bidi_stream_is_a_stream_creation_error_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_client(#{stream_type_handler => fun wt_claim/3}),
        Conn ! {quic, Fake, {stream_data, 1, response_headers(200), false}},
        ?assertEqual(?H3_STREAM_CREATION_ERROR, error_code(Conn)),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Extended CONNECT (RFC 8441 Section 3, RFC 9220 Section 3)
%%====================================================================

%% The server's SETTINGS allow it, not the client's own.
extended_connect_needs_the_server_setting_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_client(#{settings => #{enable_connect_protocol => 1}}),
        ?assertEqual(
            {error, extended_connect_not_enabled},
            quic_h3_connection:request(Conn, extended_connect())
        ),
        stop(Conn, Fake)
    end}.

extended_connect_allowed_by_the_server_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_client(#{}, #{enable_connect_protocol => 1}),
        ?assertMatch({ok, 0}, quic_h3_connection:request(Conn, extended_connect())),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Helpers
%%====================================================================

wt_claim(bidi, _StreamId, 16#41) -> claim;
wt_claim(_Dir, _StreamId, _Type) -> ignore.

start_client(Opts) ->
    start_client(Opts, #{}).

%% A client connected to a server whose SETTINGS are PeerSettings.
start_client(Opts, PeerSettings) ->
    Fake = spawn(fun fake_quic_loop/0),
    {ok, Conn} = gen_statem:start(
        quic_h3_connection, {client, Fake, <<"example.com">>, 443, Opts, self()}, []
    ),
    ok = quic_h3_connection:prime(Conn),
    Conn ! {quic, Fake, {connected, #{}}},
    wait_state(Conn, h3_connecting, 500),
    Type = quic_h3_frame:encode_stream_type(control),
    Settings = quic_h3_frame:encode_settings(PeerSettings),
    Conn ! {quic, Fake, {stream_data, 3, <<Type/binary, Settings/binary>>, false}},
    receive
        {quic_h3, Conn, connected} -> ok
    after 500 -> error(not_connected)
    end,
    {Fake, Conn}.

extended_connect() ->
    [
        {<<":method">>, <<"CONNECT">>},
        {<<":protocol">>, <<"websocket">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"example.com">>},
        {<<":path">>, <<"/chat">>}
    ].

response_headers(Status) ->
    quic_h3_frame:encode(
        {headers, quic_qpack:encode([{<<":status">>, integer_to_binary(Status)}])}
    ).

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
