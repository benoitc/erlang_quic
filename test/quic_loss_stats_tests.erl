%%% -*- erlang -*-
%%%
%%% quic:get_stats/1 reports what a connection sent and what loss
%%% detection declared lost: `bytes_sent', `packets_lost' and
%%% `bytes_lost'.
%%%
%%% `bytes_sent' is the size of every QUIC packet the connection sends,
%%% retransmissions and probes included, counted where `packets_sent' is.
%%% `packets_lost' and `bytes_lost' count the packets RFC 9002 Section 6.1
%%% declares lost, ACK-only packets too, and the size of each.
%%%
%%% The first group drives a connection state directly. The last test
%%% puts a UDP forwarder between a client and a server, so the counters
%%% are checked against the bytes that crossed the wire, with datagrams
%%% dropped on purpose.

-module(quic_loss_stats_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(S, quic_connection_test_support).
-define(CWND, 100000).
-define(TRANSFER, 400000).
-define(WINDOW, 65536).
-define(DROPS, 3).

bytes_sent_adds_up_the_packets_sent_test() ->
    S = pings(3),
    Stats = ?S:connection_stats(S),
    ?assertEqual(3, maps:get(packets_sent, Stats)),
    ?assertEqual(lists:sum(sizes(S)), maps:get(bytes_sent, Stats)).

nothing_is_lost_before_loss_detection_declares_it_test() ->
    Stats = ?S:connection_stats(pings(3)),
    ?assertEqual(0, maps:get(packets_lost, Stats)),
    ?assertEqual(0, maps:get(bytes_lost, Stats)).

%% Packet 0 falls three packets behind the largest one acknowledged: lost
%% by the packet threshold (RFC 9002 Section 6.1.1).
packet_lost_to_an_ack_is_counted_test() ->
    S0 = pings(4),
    [Size0 | _] = sizes(S0),
    S1 = quic_connection:process_frame(app, {ack, [{3, 2}], 0, undefined}, S0),
    Stats = ?S:connection_stats(S1),
    ?assertEqual(1, maps:get(packets_lost, Stats)),
    ?assertEqual(Size0, maps:get(bytes_lost, Stats)),
    %% Lost packets were sent, and nothing is sent again by an ACK alone.
    ?assertEqual(4, maps:get(packets_sent, Stats)).

%% The loss timer declares packets lost through apply_lost_packets/3, as
%% an ACK does; an ACK-only packet is counted, though it is not in flight.
packet_lost_to_a_timer_is_counted_test() ->
    S0 = pings(3),
    Sent = sent(S0),
    [Sz0, Sz1, _] = sizes(S0),
    [P0, P1, _] = Sent,
    S1 = quic_connection:apply_lost_packets(app, [P0, P1#sent_packet{in_flight = false}], S0),
    Stats = ?S:connection_stats(S1),
    ?assertEqual(2, maps:get(packets_lost, Stats)),
    ?assertEqual(Sz0 + Sz1, maps:get(bytes_lost, Stats)).

nothing_lost_is_counted_for_an_empty_loss_test() ->
    S0 = pings(1),
    S1 = quic_connection:apply_lost_packets(app, [], S0),
    ?assertMatch(#{packets_lost := 0, bytes_lost := 0}, ?S:connection_stats(S1)).

%% A client and a server over UDP with a forwarder in between. Their
%% bytes_sent must match what the forwarder saw each of them send, the
%% handshake and the server's coalesced Initial and Handshake packets
%% included. Large datagrams dropped on the way are declared lost, then
%% sent again.
counters_match_the_wire_test_() ->
    {timeout, 120, fun() ->
        with_forwarder(fun(Conn, ServerConn, Fwd) ->
            ?assert(
                quic_test_wait:until(
                    fun() -> wire_matches(Conn, ServerConn, Fwd) end, 10000
                ),
                {handshake, stats(Conn), stats(ServerConn), wire(Fwd)}
            ),
            {ok, StreamId} = quic:open_unidirectional_stream(Conn),
            Fwd ! {drop_large_from_client, ?DROPS},
            Data = binary:copy(<<"x">>, ?TRANSFER),
            ok = quic:send_data(Conn, StreamId, Data, true),
            receive
                {received, ?TRANSFER} -> ok
            after 30000 -> error(transfer_timeout)
            end,
            ?assert(
                quic_test_wait:until(
                    fun() -> wire_matches(Conn, ServerConn, Fwd) end, 10000
                ),
                {transfer, stats(Conn), stats(ServerConn), wire(Fwd)}
            ),
            ?assert(
                quic_test_wait:until(
                    fun() -> maps:get(packets_lost, stats(Conn)) >= ?DROPS end, 10000
                ),
                stats(Conn)
            ),
            Stats = stats(Conn),
            Lost = maps:get(packets_lost, Stats),
            %% Each packet dropped carried data, so it was over 1000 bytes.
            ?assert(maps:get(bytes_lost, Stats) >= ?DROPS * 1000, Stats),
            ?assert(Lost =< maps:get(packets_sent, Stats), Stats),
            ?assert(maps:get(bytes_lost, Stats) =< maps:get(bytes_sent, Stats), Stats)
        end)
    end}.

wire_matches(Conn, ServerConn, Fwd) ->
    #{from_client := FromClient, from_server := FromServer} = wire(Fwd),
    maps:get(bytes_sent, stats(Conn)) =:= FromClient andalso
        maps:get(bytes_sent, stats(ServerConn)) =:= FromServer.

stats(Conn) ->
    {ok, Stats} = quic:get_stats(Conn),
    Stats.

wire(Fwd) ->
    Ref = make_ref(),
    Fwd ! {wire, self(), Ref},
    receive
        {Ref, Wire} -> Wire
    after 5000 -> error(forwarder_timeout)
    end.

%% A connected client with a handful of PINGs sent, none acknowledged.
pings(N) ->
    lists:foldl(fun(_, S) -> quic_connection:send_frame(ping, S) end, sender(), lists:seq(1, N)).

sender() ->
    S = ?S:state_for_admission(0, 0, 1000000, 1000000),
    CC = quic_cc:new(#{algorithm => newreno, initial_window => ?CWND}),
    S#state{
        loss_state = quic_loss:on_handshake_confirmed(quic_loss:new()),
        cc_state = CC,
        owner = self(),
        transport_params = #{},
        max_data_local = 1000000
    }.

sent(State) ->
    [P || {_, P} <- lists:sort(maps:to_list(quic_loss:sent_packets(app, State#state.loss_state)))].

sizes(State) ->
    [Size || #sent_packet{size = Size} <- sent(State)].

%%====================================================================
%% UDP forwarder
%%====================================================================

with_forwarder(Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    Test = self(),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = list_to_atom("loss_stats_" ++ integer_to_list(erlang:unique_integer([positive]))),
    {ok, _} = quic:start_server(Name, 0, #{
        cert => Cert,
        key => Key,
        alpn => [<<"sink">>],
        %% Less in flight than the forwarder's receive buffer holds, or the
        %% kernel drops datagrams the forwarder never counts.
        max_data => ?WINDOW,
        max_stream_data_uni => ?WINDOW,
        max_receive_window => ?WINDOW,
        connection_handler => fun(Conn, _Ref) ->
            Test ! {server_conn, Conn},
            {ok, spawn(fun() -> sink(Test, 0) end)}
        end
    }),
    {ok, Port} = quic:get_server_port(Name),
    Fwd = spawn_link(fun() -> forwarder(Port, Test) end),
    FwdPort =
        receive
            {Fwd, port, P} -> P
        after 5000 -> error(forwarder_timeout)
        end,
    try
        {ok, Conn} = quic:connect(
            "127.0.0.1", FwdPort, #{verify => false, alpn => [<<"sink">>]}, self()
        ),
        try
            receive
                {quic, Conn, {connected, _}} -> ok
            after 5000 -> error(connect_timeout)
            end,
            ServerConn =
                receive
                    {server_conn, C} -> C
                after 5000 -> error(no_server_connection)
                end,
            Fun(Conn, ServerConn, Fwd)
        after
            quic:safe_close(Conn, normal)
        end
    after
        quic:stop_server(Name),
        unlink(Fwd),
        exit(Fwd, kill)
    end.

sink(Test, Total) ->
    receive
        {quic, _, {stream_data, _, Data, Fin}} ->
            New = Total + byte_size(Data),
            Fin andalso (Test ! {received, New}),
            sink(Test, New);
        _ ->
            sink(Test, Total)
    end.

%% Forwards datagrams between one client and the server, and counts the
%% bytes each side sent. {drop_large_from_client, N} drops the next N
%% datagrams of over 1000 bytes the client sends.
forwarder(ServerPort, Parent) ->
    {ok, Socket} = gen_udp:open(0, [
        binary, {active, true}, {ip, {127, 0, 0, 1}}, {recbuf, 212992}
    ]),
    {ok, Port} = inet:port(Socket),
    Parent ! {self(), port, Port},
    forwarder_loop(Socket, ServerPort, undefined, 0, #{from_client => 0, from_server => 0}).

forwarder_loop(Socket, ServerPort, Client, Drop, Wire) ->
    receive
        {udp, Socket, {127, 0, 0, 1}, ServerPort, Data} when Client =/= undefined ->
            ok = gen_udp:send(Socket, {127, 0, 0, 1}, Client, Data),
            forwarder_loop(Socket, ServerPort, Client, Drop, add(from_server, Data, Wire));
        {udp, Socket, {127, 0, 0, 1}, ClientPort, Data} when ClientPort =/= ServerPort ->
            Wire1 = add(from_client, Data, Wire),
            case Drop > 0 andalso byte_size(Data) > 1000 of
                true ->
                    forwarder_loop(Socket, ServerPort, ClientPort, Drop - 1, Wire1);
                false ->
                    ok = gen_udp:send(Socket, {127, 0, 0, 1}, ServerPort, Data),
                    forwarder_loop(Socket, ServerPort, ClientPort, Drop, Wire1)
            end;
        {drop_large_from_client, N} ->
            forwarder_loop(Socket, ServerPort, Client, N, Wire);
        {wire, From, Ref} ->
            From ! {Ref, Wire},
            forwarder_loop(Socket, ServerPort, Client, Drop, Wire)
    end.

add(Key, Data, Wire) ->
    maps:update_with(Key, fun(N) -> N + byte_size(Data) end, Wire).
