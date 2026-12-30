%%% -*- erlang -*-
%%%
%%% Unit tests for the HTTP/3 `early_data` state which opens H3
%%% critical streams + sends SETTINGS as 0-RTT, accepts requests as
%%% 0-RTT, and converges to `connected` (or `h3_connecting`) once
%%% QUIC is at 1-RTT and peer SETTINGS arrive.

-module(quic_h3_early_data_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

setup() ->
    meck:new(quic, [passthrough]),
    meck:expect(quic, set_owner_sync, fun(_, _) -> ok end),
    meck:expect(quic, close, fun(_) -> ok end),
    meck:expect(quic, close, fun(_, _, _) -> ok end),
    meck:expect(quic, has_early_keys, fun(_) -> true end),
    meck:expect(quic, datagram_max_size, fun(_) -> 0 end),
    UniCounter = counters:new(1, []),
    BidiCounter = counters:new(1, []),
    meck:expect(quic, open_unidirectional_stream, fun(_) ->
        counters:add(UniCounter, 1, 1),
        N = counters:get(UniCounter, 1),
        %% Server-initiated uni streams use IDs 3, 7, 11... per RFC 9000.
        %% Client uses 2, 6, 10... For testing we just need fresh IDs.
        {ok, (N - 1) * 4 + 2}
    end),
    meck:expect(quic, open_stream, fun(_) ->
        counters:add(BidiCounter, 1, 1),
        N = counters:get(BidiCounter, 1),
        %% Client bidi: 0, 4, 8...
        {ok, (N - 1) * 4}
    end),
    meck:expect(quic, send_data, fun(_, _, _, _) -> ok end),
    ok.

teardown(_) ->
    meck:unload(quic),
    ok.

early_data_enter_opens_streams_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        FakeQuicConn = spawn_link(fun fake_quic_loop/0),
        {ok, H3Conn} = start_client_h3(FakeQuicConn),
        ok = quic_h3_connection:prime(H3Conn),
        wait_state(H3Conn, early_data, 500),
        ?assertEqual(early_data, current_state(H3Conn)),
        ?assert(meck:num_calls(quic, open_unidirectional_stream, '_') >= 3),
        ?assert(meck:num_calls(quic, send_data, '_') >= 1),
        stop_h3(H3Conn, FakeQuicConn)
    end}.

early_data_request_sends_headers_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        FakeQuicConn = spawn_link(fun fake_quic_loop/0),
        {ok, H3Conn} = start_client_h3(FakeQuicConn),
        ok = quic_h3_connection:prime(H3Conn),
        wait_state(H3Conn, early_data, 500),
        Headers = [
            {<<":method">>, <<"GET">>},
            {<<":scheme">>, <<"https">>},
            {<<":authority">>, <<"example.com">>},
            {<<":path">>, <<"/">>}
        ],
        Result = quic_h3_connection:request(H3Conn, Headers),
        ?assertMatch({ok, _StreamId}, Result),
        ?assertEqual(early_data, current_state(H3Conn)),
        stop_h3(H3Conn, FakeQuicConn)
    end}.

%% RFC 8470 Section 4: a method that is not safe, or not known, is not
%% sent as early data. The request goes out once the handshake is done.
unsafe_request_waits_for_the_handshake_test_() ->
    [
        {setup, fun setup/0, fun teardown/1, fun() -> held_until_connected(Method, Order) end}
     || Method <- [<<"POST">>, <<"PUT">>, <<"DELETE">>, <<"PURGE">>],
        Order <- [settings_first, handshake_first]
    ].

held_until_connected(Method, Order) ->
    FakeQuicConn = spawn_link(fun fake_quic_loop/0),
    {ok, H3Conn} = start_client_h3(FakeQuicConn),
    ok = quic_h3_connection:prime(H3Conn),
    wait_state(H3Conn, early_data, 500),
    Self = self(),
    Caller = spawn_link(fun() ->
        Self ! {self(), quic_h3_connection:request(H3Conn, request_headers(Method))}
    end),
    receive
        {Caller, Early} -> ?assertEqual(held, Early)
    after 100 -> ok
    end,
    ?assertEqual(0, meck:num_calls(quic, open_stream, '_')),
    case Order of
        settings_first ->
            send_peer_settings(H3Conn, FakeQuicConn),
            wait_settings_received(H3Conn, 500),
            H3Conn ! {quic, FakeQuicConn, {connected, #{}}};
        handshake_first ->
            %% Through h3_connecting, where the request is still held.
            H3Conn ! {quic, FakeQuicConn, {connected, #{}}},
            wait_state(H3Conn, h3_connecting, 500),
            send_peer_settings(H3Conn, FakeQuicConn)
    end,
    receive
        {Caller, Reply} -> ?assertMatch({ok, _}, Reply)
    after 1000 -> ?assert(false)
    end,
    ?assertEqual(connected, current_state(H3Conn)),
    ?assertEqual(1, meck:num_calls(quic, open_stream, '_')),
    stop_h3(H3Conn, FakeQuicConn).

%% The caller can say a request is safe to send early.
unsafe_request_with_early_data_option_is_sent_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        FakeQuicConn = spawn_link(fun fake_quic_loop/0),
        {ok, H3Conn} = start_client_h3(FakeQuicConn),
        ok = quic_h3_connection:prime(H3Conn),
        wait_state(H3Conn, early_data, 500),
        ?assertMatch(
            {ok, _},
            quic_h3_connection:request(H3Conn, request_headers(<<"POST">>), #{
                early_data => true, end_stream => false
            })
        ),
        ?assertEqual(early_data, current_state(H3Conn)),
        stop_h3(H3Conn, FakeQuicConn)
    end}.

safe_requests_are_sent_early_test_() ->
    [
        {setup, fun setup/0, fun teardown/1, fun() ->
            FakeQuicConn = spawn_link(fun fake_quic_loop/0),
            {ok, H3Conn} = start_client_h3(FakeQuicConn),
            ok = quic_h3_connection:prime(H3Conn),
            wait_state(H3Conn, early_data, 500),
            ?assertMatch({ok, _}, quic_h3_connection:request(H3Conn, request_headers(Method))),
            ?assertEqual(early_data, current_state(H3Conn)),
            stop_h3(H3Conn, FakeQuicConn)
        end}
     || Method <- [<<"GET">>, <<"HEAD">>, <<"OPTIONS">>]
    ].

request_headers(Method) ->
    [
        {<<":method">>, Method},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"example.com">>},
        {<<":path">>, <<"/">>}
    ].

convergence_both_flags_advances_to_connected_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        FakeQuicConn = spawn_link(fun fake_quic_loop/0),
        {ok, H3Conn} = start_client_h3(FakeQuicConn),
        ok = quic_h3_connection:prime(H3Conn),
        wait_state(H3Conn, early_data, 500),
        send_peer_settings(H3Conn, FakeQuicConn),
        wait_settings_received(H3Conn, 500),
        ?assertEqual(early_data, current_state(H3Conn)),
        H3Conn ! {quic, FakeQuicConn, {connected, #{}}},
        wait_state(H3Conn, connected, 500),
        ?assertEqual(connected, current_state(H3Conn)),
        stop_h3(H3Conn, FakeQuicConn)
    end}.

convergence_quic_first_falls_back_to_h3_connecting_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        FakeQuicConn = spawn_link(fun fake_quic_loop/0),
        {ok, H3Conn} = start_client_h3(FakeQuicConn),
        ok = quic_h3_connection:prime(H3Conn),
        wait_state(H3Conn, early_data, 500),
        H3Conn ! {quic, FakeQuicConn, {connected, #{}}},
        wait_state(H3Conn, h3_connecting, 500),
        ?assertEqual(h3_connecting, current_state(H3Conn)),
        %% RFC 9114 §6.2.1: a client opens exactly one control, one QPACK
        %% encoder, and one QPACK decoder stream. The fallback from
        %% early_data to h3_connecting must NOT re-run open_critical_streams.
        ?assertEqual(3, meck:num_calls(quic, open_unidirectional_stream, '_')),
        stop_h3(H3Conn, FakeQuicConn)
    end}.

%%% Helpers

start_client_h3(QuicConn) ->
    quic_h3_connection:start_link(QuicConn, <<"example.com">>, 443, #{}).

current_state(Pid) ->
    {StateName, _StateData} = sys:get_state(Pid, 1000),
    StateName.

wait_state(_Pid, Target, Timeout) when Timeout =< 0 ->
    erlang:error({timeout_waiting_for_state, Target});
wait_state(Pid, Target, Timeout) ->
    case current_state(Pid) of
        Target ->
            ok;
        _ ->
            timer:sleep(10),
            wait_state(Pid, Target, Timeout - 10)
    end.

wait_settings_received(_Pid, Timeout) when Timeout =< 0 ->
    erlang:error(timeout_waiting_for_peer_settings);
wait_settings_received(Pid, Timeout) ->
    case quic_h3_connection:get_peer_settings(Pid) of
        undefined ->
            timer:sleep(10),
            wait_settings_received(Pid, Timeout - 10);
        _ ->
            ok
    end.

%% Fake a peer SETTINGS frame arriving on a server-initiated control
%% stream. The peer first sends the stream type varint (0x00) followed
%% by the SETTINGS frame.
send_peer_settings(H3Conn, FakeQuicConn) ->
    %% Server-initiated uni stream uses ID 3 (RFC 9000).
    StreamId = 3,
    StreamTypeBin = quic_h3_frame:encode_stream_type(control),
    SettingsBin = quic_h3_frame:encode_settings(#{}),
    Payload = <<StreamTypeBin/binary, SettingsBin/binary>>,
    H3Conn ! {quic, FakeQuicConn, {stream_data, StreamId, Payload, false}},
    ok.

stop_h3(H3Conn, FakeQuicConn) ->
    unlink(H3Conn),
    exit(H3Conn, shutdown),
    unlink(FakeQuicConn),
    exit(FakeQuicConn, shutdown),
    ok.

fake_quic_loop() ->
    receive
        stop -> ok;
        _ -> fake_quic_loop()
    end.

%%====================================================================
%% 0-RTT rejected while the critical streams are being opened
%%====================================================================

%% The client makes seven calls to open its critical streams and send
%% SETTINGS. The rejection comes before call N, and the connection is up
%% at once or only after the client has made its calls. Either way there is
%% one stream of each type in the end, and SETTINGS on the control stream.
rejection_while_opening_test_() ->
    [
        {
            lists:concat(["before call ", N, ", then ", Then]),
            {setup, fun setup/0, fun teardown/1, fun() -> rejection_while_opening(N, Then) end}
        }
     || N <- lists:seq(1, 8), Then <- [handshaking, connected]
    ].

rejection_while_opening(N, Then) ->
    meck:expect(quic, open_unidirectional_stream, fun(QC) ->
        quic_call(QC, open_unidirectional_stream)
    end),
    meck:expect(quic, send_data, fun(QC, Id, Data, Fin) ->
        quic_call(QC, {send_data, Id, Data, Fin})
    end),
    Quic = spawn_link(fun() -> quic_process(N, Then) end),
    {ok, H3Conn} = start_client_h3(Quic),
    Quic ! {owner, H3Conn},
    ok = quic_h3_connection:prime(H3Conn),
    ?assertMatch({early_data, _}, sys:get_state(H3Conn)),
    Quic ! connect,
    ok = quic_call(Quic, sync),
    ?assertMatch({h3_connecting, _}, sys:get_state(H3Conn)),
    Sent = quic_call(Quic, sent),
    Type = fun(T) -> iolist_to_binary(quic_h3_frame:encode_stream_type(T)) end,
    [Control] = [S || S <- Sent, binary:part(S, 0, 1) =:= Type(control)],
    ?assert(byte_size(Control) > 1),
    ?assertEqual(
        lists:sort([Type(qpack_encoder), Type(qpack_decoder)]), lists:sort(Sent -- [Control])
    ),
    %% No ID was left out: the next stream is the fourth.
    ?assertEqual({ok, 14}, quic_call(Quic, open_unidirectional_stream)),
    stop_h3(H3Conn, Quic).

quic_call(Quic, Call) ->
    Ref = make_ref(),
    Quic ! {call, {self(), Ref}, Call},
    receive
        {Ref, Reply} -> Reply
    after 5000 -> error({no_reply, Call})
    end.

%% The client's side of a QUIC connection in the handshake, without the
%% process around it: quic_connection's own state functions answer.
quic_process(N, Then) ->
    receive
        {owner, Owner} -> ok
    end,
    S = quic_connection_test_support:zero_rtt_client([0]),
    quic_loop(#{
        calls_left => N,
        'then' => Then,
        name => handshaking,
        sent => #{},
        state => S#state{
            owner = Owner,
            streams = #{},
            next_stream_id_bidi = 0,
            next_stream_id_uni = 2,
            max_streams_uni_remote = 100,
            max_data_remote = 1000000
        }
    }).

quic_loop(#{state := S, sent := Sent} = Q) ->
    receive
        connect ->
            #{state := S1} = Q1 = reject(Q),
            S1#state.owner ! {quic, self(), {connected, #{}}},
            quic_loop(Q1#{name := connected});
        {call, From, sync} ->
            %% The connection process has read `connected' and made its calls.
            Self = self(),
            Owner = S#state.owner,
            spawn_link(fun() ->
                _ = sys:get_state(Owner),
                Self ! {synced, From}
            end),
            quic_loop(Q);
        {synced, {Pid, Ref}} ->
            Pid ! {Ref, ok},
            quic_loop(Q);
        {call, {Pid, Ref}, sent} ->
            Pid ! {Ref, [iolist_to_binary(D) || D <- maps:values(Sent)]},
            quic_loop(Q);
        {call, {Pid, Ref}, Call} ->
            #{state := S1, name := Name} = Q1 = count_call(Q),
            {keep_state, S2, [{reply, _, Reply}]} = quic_connection:Name({call, Pid}, Call, S1),
            Pid ! {Ref, Reply},
            quic_loop(note_sent(Call, Reply, Q1#{state := S2}));
        stop ->
            ok
    end.

count_call(#{calls_left := 1, 'then' := Then} = Q) -> (reject(Q))#{name := Then};
count_call(#{calls_left := Left} = Q) -> Q#{calls_left := Left - 1}.

%% The server's EncryptedExtensions turned the early data down.
reject(#{calls_left := 0} = Q) ->
    Q;
reject(#{state := #state{hs = HS} = S, sent := Sent} = Q) ->
    S1 = quic_connection:finalize_zero_rtt_state(S#state{hs = HS#hs{early_data_accepted = false}}),
    Q#{calls_left := 0, state := S1, sent := maps:with(maps:keys(S1#state.streams), Sent)}.

%% Data for a stream that is gone is dropped once the connection is up.
note_sent(
    {send_data, Id, Data, _}, ok, #{state := #state{streams = Streams}, sent := Sent} = Q
) when
    is_map_key(Id, Streams)
->
    Q#{sent := Sent#{Id => [maps:get(Id, Sent, []), Data]}};
note_sent(_Call, _Reply, Q) ->
    Q.
