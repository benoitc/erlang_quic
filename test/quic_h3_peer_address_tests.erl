%%% -*- erlang -*-
%%%
%%% With `notify_peer_address => true' the owner of an HTTP/3 connection
%%% is told each time the peer's address changes (RFC 9000 Section 9.3),
%%% before the requests that come from there.

-module(quic_h3_peer_address_tests).

-include_lib("eunit/include/eunit.hrl").

-define(OLD, {{127, 0, 0, 1}, 40000}).
-define(NEW, {{127, 0, 0, 1}, 40001}).
-define(MOVED, {peer_address_changed, ?OLD, ?NEW}).
-define(WAIT_MS, 5000).

%%====================================================================
%% Each state of the connection passes it on
%%====================================================================

every_state_tells_the_owner_test_() ->
    [
        {atom_to_list(Name), fun() -> passed_on_in(Name) end}
     || Name <- [
            bootstrapping,
            awaiting_quic,
            early_data,
            h3_connecting,
            connected,
            goaway_sent,
            goaway_received
        ]
    ].

passed_on_in(Name) ->
    Fake = spawn(fun() ->
        receive
            stop -> ok
        end
    end),
    {ok, Conn} = gen_statem:start(quic_h3_connection, {server, Fake, #{}, self()}, []),
    _ = sys:replace_state(Conn, fun({_, Data}) -> {Name, Data} end),
    Conn ! {quic, Fake, ?MOVED},
    %% Another connection's event is not ours.
    Conn ! {quic, self(), {peer_address_changed, ?NEW, ?OLD}},
    {Name, _} = sys:get_state(Conn),
    ?assertEqual([?MOVED], events(Conn)),
    exit(Conn, kill),
    Fake ! stop.

%%====================================================================
%% An owner that does not keep up
%%====================================================================

%% In a process of their own, whose mailbox holds nothing else.
slow_owner_test_() ->
    {spawn, fun told_the_latest_when_caught_up/0}.

%% The peer can move with every packet, and does not stop.
told_the_latest_when_caught_up() ->
    {Fake, Conn} = start(#{max_owner_queue => 50}),
    [self() ! filler || _ <- lists:seq(1, 100)],
    [Conn ! {quic, Fake, {peer_address_changed, addr(N - 1), addr(N)}} || N <- lists:seq(1, 1000)],
    _ = sys:get_state(Conn),
    ?assertEqual([], events(Conn)),
    drop_fillers(),
    receive
        {quic_h3, Conn, Event} -> ?assertEqual({peer_address_changed, addr(0), addr(1000)}, Event)
    after ?WAIT_MS -> error(not_told)
    end,
    ?assertEqual([], events(Conn)),
    stop(Fake, Conn).

addr(N) -> {{127, 0, 0, 1}, 40000 + N}.

drop_fillers() ->
    receive
        filler -> drop_fillers()
    after 0 -> ok
    end.

start(Opts) ->
    Fake = spawn(fun() ->
        receive
            stop -> ok
        end
    end),
    {ok, Conn} = gen_statem:start(quic_h3_connection, {server, Fake, Opts, self()}, []),
    _ = sys:replace_state(Conn, fun({_, Data}) -> {connected, Data} end),
    {Fake, Conn}.

stop(Fake, Conn) ->
    exit(Conn, kill),
    Fake ! stop.

%%====================================================================
%% Real connections
%%====================================================================

%% The client's port changes between two requests, as when a NAT forgets
%% it.
rebinding_is_told_before_the_request_test_() ->
    {timeout, 30, fun() ->
        with_server(#{notify_peer_address => true}, fun(Client, Server, Relay) ->
            {ok, First} = request(Client, <<"/1">>),
            [{request, First, _, <<"/1">>, _}] = until_request(Server),
            Known = peer(Server),
            New = rebind(Relay),
            ?assertNotEqual(Known, New),
            {ok, Second} = request(Client, <<"/2">>),
            ?assertMatch(
                [{peer_address_changed, Known, New}, {request, Second, _, <<"/2">>, _}],
                until_request(Server)
            ),
            ?assertEqual(New, peer(Server))
        end)
    end}.

off_by_default_test_() ->
    {timeout, 30, fun() ->
        with_server(#{}, fun(Client, Server, Relay) ->
            {ok, _} = request(Client, <<"/1">>),
            [_] = until_request(Server),
            New = rebind(Relay),
            {ok, _} = request(Client, <<"/2">>),
            ?assertMatch([{request, _, _, <<"/2">>, _}], until_request(Server)),
            ?assertEqual(New, peer(Server))
        end)
    end}.

bad_option_is_refused_test() ->
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    ?assertError(
        {bad_opts, {notify_peer_address, 1}},
        quic_h3:start_server(h3_peer_address_bad, 0, #{
            cert => Cert, key => Key, notify_peer_address => 1
        })
    ).

%%====================================================================
%% Helpers
%%====================================================================

with_server(Extra, F) ->
    {ok, _} = application:ensure_all_started(quic),
    Test = self(),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = list_to_atom(
        "h3_peer_address_" ++ integer_to_list(erlang:unique_integer([positive]))
    ),
    Opts = #{
        cert => Cert,
        key => Key,
        connection_handler => fun(_) ->
            #{owner => Test, handler => none, request_end_stream => false}
        end
    },
    {ok, _} = quic_h3:start_server(Name, 0, maps:merge(Opts, Extra)),
    {ok, Port} = quic:get_server_port(Name),
    {Relay, RelayPort} = start_relay(Port),
    try
        {ok, Client} = quic_h3:connect("127.0.0.1", RelayPort, #{verify => false, sync => true}),
        Server =
            receive
                {quic_h3, Pid, connected} when Pid =/= Client -> Pid
            after ?WAIT_MS -> error(no_server_connection)
            end,
        F(Client, Server, Relay),
        quic_h3:close(Client)
    after
        Relay ! stop,
        quic_h3:stop_server(Name)
    end.

request(Client, Path) ->
    quic_h3:request(Client, [
        {<<":method">>, <<"GET">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"localhost">>},
        {<<":path">>, Path}
    ]).

peer(Server) ->
    {ok, Peer} = quic:peername(quic_h3:get_quic_conn(Server)),
    Peer.

%% The owner's events up to the next request, without the bodies.
until_request(Server) ->
    receive
        {quic_h3, Server, {data, _, _, _}} -> until_request(Server);
        {quic_h3, Server, Event} when element(1, Event) =:= request -> [Event];
        {quic_h3, Server, Event} -> [Event | until_request(Server)]
    after ?WAIT_MS -> error(no_request)
    end.

events(Conn) ->
    receive
        {quic_h3, Conn, Event} -> [Event | events(Conn)]
    after 0 -> []
    end.

%% A UDP relay whose side towards the server changes port on demand.
start_relay(ServerPort) ->
    Test = self(),
    Pid = spawn_link(fun() ->
        {ok, Front} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}, {active, true}]),
        {ok, Port} = inet:port(Front),
        Test ! {relay_port, self(), Port},
        relay(Front, open_back(), undefined, ServerPort)
    end),
    receive
        {relay_port, Pid, Port} -> {Pid, Port}
    after ?WAIT_MS -> error(no_relay)
    end.

open_back() ->
    {ok, Back} = gen_udp:open(0, [binary, {ip, {127, 0, 0, 1}}, {active, true}]),
    Back.

rebind(Relay) ->
    Relay ! {rebind, self()},
    receive
        {rebound, Relay, Port} -> {{127, 0, 0, 1}, Port}
    after ?WAIT_MS -> error(no_rebind)
    end.

relay(Front, Back, Client, ServerPort) ->
    receive
        {udp, Front, _, ClientPort, Data} ->
            ok = gen_udp:send(Back, {127, 0, 0, 1}, ServerPort, Data),
            relay(Front, Back, ClientPort, ServerPort);
        {udp, Back, _, _, Data} ->
            ok = gen_udp:send(Front, {127, 0, 0, 1}, Client, Data),
            relay(Front, Back, Client, ServerPort);
        {udp, _Gone, _, _, _} ->
            relay(Front, Back, Client, ServerPort);
        {rebind, From} ->
            New = open_back(),
            ok = gen_udp:close(Back),
            {ok, Port} = inet:port(New),
            From ! {rebound, self(), Port},
            relay(Front, New, Client, ServerPort);
        stop ->
            ok
    end.
