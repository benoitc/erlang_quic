%%% -*- erlang -*-
%%%
%%% The distribution handshake over QUIC, end to end between two peers:
%%% a node with the wrong cookie is refused before it is up, and neither
%%% side advertises the connection-wide atom cache, which quic_dist
%%% rejects because its streams are not ordered with one another.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_dist_handshake_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic_dist.hrl").

-export([
    all/0,
    suite/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2
]).

-export([
    wrong_cookie_refused/1,
    atom_cache_flag_rejected/1,
    idle_peers_do_not_keep_a_node_out/1
]).

-define(MAX_CONNECTIONS, 4).

%% Run on the peers.
-export([
    start_monitor/0,
    monitor_loop/1,
    nodeups/1,
    start_tracer/0,
    tracer_loop/1,
    flags_seen/1
]).

-define(CALL_MS, 30000).

suite() ->
    [{timetrap, {minutes, 3}}].

all() ->
    [wrong_cookie_refused, atom_cache_flag_rejected, idle_peers_do_not_keep_a_node_out].

init_per_suite(Config) ->
    CertDir = filename:join(?config(priv_dir, Config), "certs"),
    {ok, Certs} = quic_dist_peer:generate_certs(CertDir),
    [{certs, Certs} | Config].

end_per_suite(_Config) ->
    ok.

init_per_testcase(Case, Config) ->
    Args =
        case Case of
            idle_peers_do_not_keep_a_node_out ->
                Max = integer_to_list(?MAX_CONNECTIONS),
                ["-quic", "dist", "[{max_connections," ++ Max ++ "}]"];
            _ ->
                []
        end,
    case quic_dist_peer:start("hs", 2, ?config(certs, Config), Args) of
        {ok, Peers} -> [{peers, Peers} | Config];
        {error, Reason} -> ct:fail({peer_start_failed, Reason})
    end.

end_per_testcase(_Case, Config) ->
    quic_dist_peer:stop(?config(peers, Config)).

%%====================================================================
%% Cases
%%====================================================================

%% A connects with a cookie B does not have: refused, and B never sees
%% A up. With the right cookie the same pair connects.
wrong_cookie_refused(Config) ->
    [#{peer := A, node := NodeA}, #{peer := B, node := NodeB}] = ?config(peers, Config),
    Monitor = peer:call(B, ?MODULE, start_monitor, [], ?CALL_MS),
    Cookie = peer:call(A, erlang, get_cookie, [], ?CALL_MS),
    true = peer:call(A, erlang, set_cookie, [NodeB, wrong], ?CALL_MS),
    ?assertEqual(pang, peer:call(A, net_adm, ping, [NodeB], ?CALL_MS)),
    ?assertEqual([], peer:call(B, ?MODULE, nodeups, [Monitor], ?CALL_MS)),
    ?assertEqual([], peer:call(B, erlang, nodes, [], ?CALL_MS)),
    ?assertEqual([], peer:call(A, erlang, nodes, [], ?CALL_MS)),
    true = peer:call(A, erlang, set_cookie, [NodeB, Cookie], ?CALL_MS),
    ?assertEqual(pong, ping(A, NodeB, 10)),
    ?assertEqual([NodeA], peer:call(B, ?MODULE, nodeups, [Monitor], ?CALL_MS)).

%% The flags each side reads in the other's name or challenge message
%% leave out every flag dist_util says needs ordered delivery.
atom_cache_flag_rejected(Config) ->
    [#{peer := A}, #{peer := B, node := NodeB}] = ?config(peers, Config),
    TracerA = peer:call(A, ?MODULE, start_tracer, [], ?CALL_MS),
    TracerB = peer:call(B, ?MODULE, start_tracer, [], ?CALL_MS),
    ?assertEqual(pong, peer:call(A, net_adm, ping, [NodeB], ?CALL_MS)),
    lists:foreach(
        fun({Peer, Tracer}) ->
            Strict = peer:call(Peer, dist_util, strict_order_flags, [], ?CALL_MS),
            ?assert(Strict > 0),
            Flags = peer:call(Peer, ?MODULE, flags_seen, [Tracer], ?CALL_MS),
            ct:pal("~p read flags ~p, strict order flags ~p", [Peer, Flags, Strict]),
            ?assertMatch([_ | _], Flags),
            ?assertEqual([], [F || F <- Flags, (F band Strict) =/= 0])
        end,
        [{A, TracerA}, {B, TracerB}]
    ).

%% Peers that connect and never start the distribution handshake hold all
%% the connections B accepts. A gets in all the same, and once it is in,
%% more of them do not push it out.
idle_peers_do_not_keep_a_node_out(Config) ->
    [#{peer := A, node := NodeA}, #{peer := B, node := NodeB, port := Port}] =
        ?config(peers, Config),
    {ok, _} = application:ensure_all_started(quic),
    _ = [idle_peer(Port) || _ <- lists:seq(1, ?MAX_CONNECTIONS)],
    ?assertEqual(pong, peer:call(A, net_adm, ping, [NodeB], ?CALL_MS)),
    _ = [idle_peer(Port) || _ <- lists:seq(1, 2 * ?MAX_CONNECTIONS)],
    timer:sleep(500),
    ?assertEqual([NodeA], peer:call(B, erlang, nodes, [], ?CALL_MS)),
    ?assertEqual([NodeB], peer:call(A, erlang, nodes, [], ?CALL_MS)).

idle_peer(Port) ->
    {ok, Conn} = quic:connect(
        "127.0.0.1", Port, #{alpn => [?QUIC_DIST_ALPN], verify => false}, self()
    ),
    receive
        {quic, Conn, {connected, _}} -> Conn
    after 5000 -> ct:fail(idle_peer_refused)
    end.

ping(_Peer, _Node, 0) ->
    pang;
ping(Peer, Node, N) ->
    case peer:call(Peer, net_adm, ping, [Node], ?CALL_MS) of
        pong ->
            pong;
        pang ->
            timer:sleep(500),
            ping(Peer, Node, N - 1)
    end.

%%====================================================================
%% Run on the peers
%%====================================================================

start_monitor() ->
    Pid = spawn(?MODULE, monitor_loop, [self()]),
    receive
        {monitoring, Pid} -> Pid
    after 5000 -> error(monitor_timeout)
    end.

monitor_loop(Caller) ->
    ok = net_kernel:monitor_nodes(true),
    Caller ! {monitoring, self()},
    monitor_collect([]).

monitor_collect(Ups) ->
    receive
        {nodeup, Node} ->
            monitor_collect([Node | Ups]);
        {get, From} ->
            From ! {nodeups, self(), lists:reverse(Ups)},
            monitor_collect(Ups);
        _ ->
            monitor_collect(Ups)
    end.

nodeups(Monitor) ->
    %% Let a nodeup already on its way arrive first.
    timer:sleep(500),
    Monitor ! {get, self()},
    receive
        {nodeups, Monitor, Ups} -> Ups
    after 5000 -> timeout
    end.

%% Traces what every quic_dist_controller:recv/3 returns on this node.
start_tracer() ->
    Tracer = spawn(?MODULE, tracer_loop, [[]]),
    {module, _} = code:ensure_loaded(quic_dist_controller),
    _ = erlang:trace_pattern(
        {quic_dist_controller, recv, 3}, [{'_', [], [{return_trace}]}], [global]
    ),
    _ = erlang:trace(all, true, [call, {tracer, Tracer}]),
    Tracer.

tracer_loop(Seen) ->
    receive
        {trace, _Pid, return_from, {quic_dist_controller, recv, 3}, {ok, Data}} ->
            tracer_loop([Data | Seen]);
        {get, From} ->
            From ! {seen, self(), lists:reverse(Seen)},
            tracer_loop(Seen);
        _ ->
            tracer_loop(Seen)
    end.

%% The flags of each name ($N) and challenge ($N) message read.
flags_seen(Tracer) ->
    Tracer ! {get, self()},
    Seen =
        receive
            {seen, Tracer, S} -> S
        after 5000 -> []
        end,
    [Flags || [$N | Rest] <- Seen, <<Flags:64, _/binary>> <- [list_to_binary(Rest)]].
