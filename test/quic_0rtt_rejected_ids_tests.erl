%%% -*- erlang -*-
%%%
%%% When the server rejects 0-RTT, the client resets the state of all the
%%% streams it sent early data on (RFC 9001 Section 4.6.2). The server
%%% never saw them, so the next streams take their IDs: an ID left out
%%% would count as open at the server for good (RFC 9000 Section 2.1).

-module(quic_0rtt_rejected_ids_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

%% Stream 4 was opened and carried no early data, so it is still there.
rejected_ids_come_first_and_once_test() ->
    S0 = rejected([0, 4, 8], [0, 8], 12),
    ?assertEqual([4], maps:keys(S0#state.streams)),
    {ok, 0, S1} = quic_connection:do_open_stream(S0),
    {ok, 8, S2} = quic_connection:do_open_stream(S1),
    {ok, 12, S3} = quic_connection:do_open_stream(S2),
    {ok, 16, _} = quic_connection:do_open_stream(S3).

directions_are_apart_test() ->
    S0 = rejected([0, 2], [0, 2], 4),
    {ok, 0, S1} = quic_connection:do_open_stream(S0),
    {ok, 4, S2} = quic_connection:do_open_stream(S1),
    {ok, 2, S3} = quic_connection:do_open_unidirectional_stream(S2),
    {ok, 6, _} = quic_connection:do_open_unidirectional_stream(S3).

%% RFC 9000 Section 19.8: until it is opened again, a frame for a rejected
%% stream is for a stream not yet opened.
a_frame_for_a_rejected_stream_is_a_violation_test() ->
    S0 = rejected([0, 4], [0], 8),
    Frame = fun(Id) -> {stream, Id, 0, <<"x">>, false} end,
    ?assertMatch({0, _}, quic_connection:stream_frame_violation(Frame(0), S0)),
    ?assertEqual(none, quic_connection:stream_frame_violation(Frame(4), S0)),
    {ok, 0, S1} = quic_connection:do_open_stream(S0),
    ?assertEqual(none, quic_connection:stream_frame_violation(Frame(0), S1)).

%% With one stream allowed, the client could open none after a rejection.
one_stream_is_enough_test_() ->
    {timeout, 30, fun one_stream_is_enough/0}.

one_stream_is_enough() ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Test = self(),
    %% The server hears nothing until the client has sent its early data.
    Listening = atomics:new(1, []),
    ok = atomics:put(Listening, 1, 1),
    Opts = #{
        cert => Cert,
        key => Key,
        alpn => [<<"t">>],
        max_streams_bidi => 1,
        connection_handler => fun(_) -> {ok, spawn(fun() -> relay(Test) end)} end,
        datagram_filter => fun(_Source, Datagram) ->
            case atomics:get(Listening, 1) of
                1 -> {ok, Datagram};
                0 -> drop
            end
        end
    },
    {ok, _} = quic:start_server(?MODULE, 0, Opts),
    {ok, Port} = quic:get_server_port(?MODULE),
    First = connect(Port, #{}),
    Ticket =
        receive
            {quic, First, {session_ticket, T}} -> T
        after 5000 -> error(no_ticket)
        end,
    quic:close(First),
    %% A new server knows nothing of the ticket.
    ok = quic:stop_server(?MODULE),
    ok = atomics:put(Listening, 1, 0),
    {ok, _} = quic:start_server(?MODULE, 0, Opts),
    {ok, Port2} = quic:get_server_port(?MODULE),
    try
        Conn = connect(Port2, #{session_ticket => Ticket}),
        {ok, Early} = quic:open_stream(Conn),
        ok = quic:send_data(Conn, Early, <<"early">>, true),
        ok = atomics:put(Listening, 1, 1),
        receive
            {quic, Conn, {connected, _}} -> ok
        after 10000 -> error(not_connected)
        end,
        ?assertEqual({ok, Early}, quic:open_stream(Conn)),
        ok = quic:send_data(Conn, Early, <<"again">>, true),
        receive
            {server, {stream_data, Early, Data, true}} -> ?assertEqual(<<"again">>, Data)
        after 5000 -> error(no_data)
        end,
        quic:close(Conn)
    after
        quic:stop_server(?MODULE)
    end.

connect(Port, Extra) ->
    Opts = #{alpn => [<<"t">>], verify => false, server_name => <<"localhost">>},
    {ok, Conn} = quic:connect("127.0.0.1", Port, maps:merge(Opts, Extra), self()),
    Conn.

relay(Test) ->
    receive
        {quic, _, Event} -> Test ! {server, Event}
    end,
    relay(Test).

%% A client with streams Open, whose early data on Rejected the server
%% has just turned down.
rejected(Open, Rejected, NextBidi) ->
    ok = flush(),
    S = quic_connection_test_support:zero_rtt_client(Open),
    S1 = quic_connection:finalize_zero_rtt_state(S#state{
        owner = self(),
        next_stream_id_bidi = NextBidi,
        next_stream_id_uni = 6,
        max_streams_bidi_remote = 100,
        max_streams_uni_remote = 100,
        hs = (S#state.hs)#hs{
            early_data_accepted = false,
            zero_rtt_stream_ids = sets:from_list(Rejected, [{version, 2}])
        }
    }),
    receive
        {quic, _, {early_data_rejected, _}} -> ok
    after 0 -> error(not_told)
    end,
    S1.

%% Modules run before this one leave rejections of their own behind.
flush() ->
    receive
        {quic, _, _} -> flush()
    after 0 -> ok
    end.
