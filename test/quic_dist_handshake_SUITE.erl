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
-include_lib("kernel/include/dist.hrl").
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
    idle_peers_do_not_keep_a_node_out/1,
    framed_negotiates_alpn_v2/1,
    framed_compatible_with_370_alpn/1,
    legacy_compat_upgrades_new_peers_to_v2/1,
    legacy_compat_server_accepts_unframed_peer/1,
    legacy_compat_client_dials_unframed_peer/1,
    framed_server_fails_fast_on_unframed_peer/1,
    strict_mode_v2_only/1,
    mixed_modes_negotiate_alpn_v2/1
]).

-define(MAX_CONNECTIONS, 4).

%% Run on the peers.
-export([
    start_monitor/0,
    monitor_loop/1,
    nodeups/1,
    start_tracer/0,
    tracer_loop/1,
    flags_seen/1,
    negotiated_alpn/1,
    ping_with_connect_opts/2
]).

-define(CALL_MS, 30000).

suite() ->
    [{timetrap, {minutes, 3}}].

all() ->
    [
        wrong_cookie_refused,
        atom_cache_flag_rejected,
        idle_peers_do_not_keep_a_node_out,
        framed_negotiates_alpn_v2,
        framed_compatible_with_370_alpn,
        legacy_compat_upgrades_new_peers_to_v2,
        legacy_compat_server_accepts_unframed_peer,
        legacy_compat_client_dials_unframed_peer,
        framed_server_fails_fast_on_unframed_peer,
        strict_mode_v2_only,
        mixed_modes_negotiate_alpn_v2
    ].

init_per_suite(Config) ->
    CertDir = filename:join(?config(priv_dir, Config), "certs"),
    {ok, Certs} = quic_dist_peer:generate_certs(CertDir),
    [{certs, Certs} | Config].

end_per_suite(_Config) ->
    ok.

init_per_testcase(mixed_modes_negotiate_alpn_v2, Config) ->
    Certs = ?config(certs, Config),
    {ok, [Framed]} = quic_dist_peer:start("mf", 1, Certs, []),
    {ok, [Legacy]} = quic_dist_peer:start(
        "ml", 1, Certs, ["-quic_dist_handshake_framing", "legacy_compat"]
    ),
    {ok, [Strict]} = quic_dist_peer:start(
        "ms", 1, Certs, ["-quic_dist_handshake_framing", "strict"]
    ),
    Peers = [Framed, Legacy, Strict],
    Table = [{N, {"127.0.0.1", P}} || #{node := N, port := P} <- Peers],
    lists:foreach(
        fun(#{peer := Peer}) ->
            lists:foreach(
                fun({N, Addr}) ->
                    ok = peer:call(Peer, quic_discovery_static, register, [N, Addr], ?CALL_MS)
                end,
                Table
            )
        end,
        Peers
    ),
    [{peers, Peers} | Config];
init_per_testcase(Case, Config) ->
    Args =
        case Case of
            idle_peers_do_not_keep_a_node_out ->
                Max = integer_to_list(?MAX_CONNECTIONS),
                ["-quic", "dist", "[{max_connections," ++ Max ++ "}]"];
            legacy_compat_upgrades_new_peers_to_v2 ->
                ["-quic_dist_handshake_framing", "legacy_compat"];
            legacy_compat_server_accepts_unframed_peer ->
                ["-quic_dist_handshake_framing", "legacy_compat"];
            legacy_compat_client_dials_unframed_peer ->
                ["-quic_dist_handshake_framing", "legacy_compat"];
            strict_mode_v2_only ->
                ["-quic_dist_handshake_framing", "strict"];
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

%% Default `framed' peers negotiate `erlang-dist-2'.
framed_negotiates_alpn_v2(Config) ->
    [#{peer := A}, #{node := NodeB}] = ?config(peers, Config),
    ?assertEqual(pong, peer:call(A, net_adm, ping, [NodeB], ?CALL_MS)),
    ?assertEqual(?QUIC_DIST_ALPN_V2, peer:call(A, ?MODULE, negotiated_alpn, [NodeB], ?CALL_MS)).

%% A `framed' node connects with a peer offering only `erlang-dist'
%% (3.7.0 compatibility) using `{packet, 2}' framing on stream 0.
framed_compatible_with_370_alpn(Config) ->
    [#{peer := A}, #{node := NodeB}] = ?config(peers, Config),
    ?assertEqual(
        pong,
        peer:call(
            A,
            ?MODULE,
            ping_with_connect_opts,
            [NodeB, #{alpn => [?QUIC_DIST_ALPN]}],
            ?CALL_MS
        )
    ),
    ?assertEqual(?QUIC_DIST_ALPN, peer:call(A, ?MODULE, negotiated_alpn, [NodeB], ?CALL_MS)).

%% Two `legacy_compat' nodes automatically negotiate `erlang-dist-2'.
legacy_compat_upgrades_new_peers_to_v2(Config) ->
    [#{peer := A}, #{node := NodeB}] = ?config(peers, Config),
    ?assertEqual(pong, peer:call(A, net_adm, ping, [NodeB], ?CALL_MS)),
    ?assertEqual(?QUIC_DIST_ALPN_V2, peer:call(A, ?MODULE, negotiated_alpn, [NodeB], ?CALL_MS)).

%% A `legacy_compat' server accepts a simulated <= 3.6.2 client offering
%% `erlang-dist' with raw unframed stream 0 messages.
legacy_compat_server_accepts_unframed_peer(Config) ->
    [#{port := Port}, _] = ?config(peers, Config),
    {ok, _} = application:ensure_all_started(quic),
    {ok, Conn} = quic:connect(
        "127.0.0.1", Port, #{alpn => [?QUIC_DIST_ALPN], verify => false}, self()
    ),
    receive
        {quic, Conn, {connected, #{alpn := ?QUIC_DIST_ALPN}}} -> ok
    after 5000 ->
        ct:fail(legacy_client_connect_timeout)
    end,
    {ok, 0} = quic:open_stream(Conn),
    %% Send a raw unframed OTP send_name ($N) as <= 3.6.2 did.
    Name = <<"legacy_client@127.0.0.1">>,
    Flags =
        ?MANDATORY_DFLAGS_25 bor ?DFLAG_MANDATORY_25_DIGEST bor ?DFLAG_V4_NC bor ?DFLAG_UNLINK_ID,
    SendName = <<$N, Flags:64, 1:32, (byte_size(Name)):16, Name/binary>>,
    ok = quic:send_data(Conn, 0, SendName, false),
    %% Expect raw unframed "sok" (starts with $s, NOT <<0, 3, "sok">>).
    Reply = recv_stream0(Conn, <<>>, 5000),
    ?assertMatch(<<"sok", _/binary>>, Reply),
    quic:close(Conn, normal).

%% A `legacy_compat' client dialing a simulated <= 3.6.2 server that only
%% accepts `erlang-dist' sends raw unframed send_name and reads raw unframed
%% status + challenge, replying with raw unframed challenge_reply ($r).
legacy_compat_client_dials_unframed_peer(Config) ->
    [#{peer := A}, _] = ?config(peers, Config),
    Certs = ?config(certs, Config),
    {ok, _} = application:ensure_all_started(quic),
    {CertDer, KeyDer} = load_pem_creds(Certs),
    Parent = self(),
    ServerName = legacy_unframed_srv,
    {ok, _} = quic:start_server(ServerName, 0, #{
        cert => CertDer,
        key => KeyDer,
        alpn => [?QUIC_DIST_ALPN],
        connection_handler => fun(Conn) ->
            Pid = spawn(fun() -> legacy_unframed_server_loop(Conn, Parent) end),
            {ok, Pid}
        end
    }),
    try
        {ok, Port} = quic:get_server_port(ServerName),
        LegacyNode = 'legacy_srv@127.0.0.1',
        ok = peer:call(
            A, quic_discovery_static, register, [LegacyNode, {"127.0.0.1", Port}], ?CALL_MS
        ),
        %% Drive net_adm:ping asynchronously; our mock server answers up
        %% through raw $r challenge_reply and then closes.
        Pinger = spawn(fun() ->
            Parent ! {ping_res, peer:call(A, net_adm, ping, [LegacyNode], ?CALL_MS)}
        end),
        receive
            {legacy_srv_verified, SendName, ChallengeReply} ->
                ?assertMatch(<<$N, _/binary>>, SendName),
                ?assertMatch(<<$r, _/binary>>, ChallengeReply)
        after 10000 ->
            ct:fail(legacy_server_handshake_timeout)
        end,
        receive
            {ping_res, pang} -> ok
        after 10000 ->
            ct:fail(ping_did_not_finish)
        end,
        _ = Pinger
    after
        _ = quic:stop_server(ServerName)
    end.

%% A `framed' server fails fast when a <= 3.6.2 peer sends raw unframed
%% $N on stream 0 instead of hanging until net_setuptime (7s).
framed_server_fails_fast_on_unframed_peer(Config) ->
    [#{port := Port}, _] = ?config(peers, Config),
    {ok, _} = application:ensure_all_started(quic),
    {ok, Conn} = quic:connect(
        "127.0.0.1", Port, #{alpn => [?QUIC_DIST_ALPN], verify => false}, self()
    ),
    receive
        {quic, Conn, {connected, #{alpn := ?QUIC_DIST_ALPN}}} -> ok
    after 5000 ->
        ct:fail(connect_timeout)
    end,
    {ok, 0} = quic:open_stream(Conn),
    Name = <<"old_node@127.0.0.1">>,
    RawSendName = <<$N, 0:64, 1:32, (byte_size(Name)):16, Name/binary>>,
    T0 = erlang:monotonic_time(millisecond),
    ok = quic:send_data(Conn, 0, RawSendName, false),
    receive
        {quic, Conn, {closed, _}} ->
            Elapsed = erlang:monotonic_time(millisecond) - T0,
            ?assert(Elapsed < 2000);
        {quic, Conn, {transport_error, _, _}} ->
            Elapsed = erlang:monotonic_time(millisecond) - T0,
            ?assert(Elapsed < 2000)
    after 3000 ->
        quic:close(Conn, normal),
        ct:fail(framed_server_stalled_on_unframed_peer)
    end.

%% `strict' mode advertises only `erlang-dist-2': two strict peers connect
%% on `erlang-dist-2', a legacy-ALPN client is rejected at TLS ALPN
%% negotiation, and a strict client refuses a legacy-ALPN-only server.
strict_mode_v2_only(Config) ->
    [#{peer := A, port := PortA}, #{node := NodeB}] = ?config(peers, Config),
    Certs = ?config(certs, Config),
    {ok, _} = application:ensure_all_started(quic),

    %% Strict <-> strict connects on erlang-dist-2.
    ?assertEqual(pong, peer:call(A, net_adm, ping, [NodeB], ?CALL_MS)),
    ?assertEqual(?QUIC_DIST_ALPN_V2, peer:call(A, ?MODULE, negotiated_alpn, [NodeB], ?CALL_MS)),

    %% Client offering only legacy erlang-dist is rejected by strict server.
    {ok, Conn} = quic:connect(
        "127.0.0.1", PortA, #{alpn => [?QUIC_DIST_ALPN], verify => false}, self()
    ),
    receive
        {quic, Conn, {connected, Info}} ->
            quic:close(Conn, normal),
            ct:fail({strict_accepted_legacy_alpn, Info});
        {quic, Conn, {closed, _}} ->
            ok;
        {quic, Conn, {transport_error, _, _}} ->
            ok
    after 5000 ->
        quic:close(Conn, normal),
        ct:fail(strict_reject_timeout)
    end,

    %% Strict client fails against a legacy-ALPN-only server.
    {CertDer, KeyDer} = load_pem_creds(Certs),
    ServerName = legacy_only_strict_test_srv,
    {ok, _} = quic:start_server(ServerName, 0, #{
        cert => CertDer,
        key => KeyDer,
        alpn => [?QUIC_DIST_ALPN]
    }),
    try
        {ok, LegacyPort} = quic:get_server_port(ServerName),
        LegacyNode = 'legacy_only@127.0.0.1',
        ok = peer:call(
            A, quic_discovery_static, register, [LegacyNode, {"127.0.0.1", LegacyPort}], ?CALL_MS
        ),
        ?assertEqual(pang, peer:call(A, net_adm, ping, [LegacyNode], ?CALL_MS))
    after
        _ = quic:stop_server(ServerName)
    end.

%% Mixed modes (`framed`, `legacy_compat`, `strict`) all negotiate
%% `erlang-dist-2' in every direction, supporting the two-step rolling
%% upgrade (`legacy_compat' -> `framed' / `strict').
mixed_modes_negotiate_alpn_v2(Config) ->
    [
        #{peer := _Framed, node := NodeF},
        #{peer := Legacy},
        #{peer := Strict, node := NodeS}
    ] = ?config(peers, Config),
    ?assertEqual(pong, peer:call(Legacy, net_adm, ping, [NodeF], ?CALL_MS)),
    ?assertEqual(
        ?QUIC_DIST_ALPN_V2, peer:call(Legacy, ?MODULE, negotiated_alpn, [NodeF], ?CALL_MS)
    ),
    ?assertEqual(pong, peer:call(Legacy, net_adm, ping, [NodeS], ?CALL_MS)),
    ?assertEqual(
        ?QUIC_DIST_ALPN_V2, peer:call(Legacy, ?MODULE, negotiated_alpn, [NodeS], ?CALL_MS)
    ),
    ?assertEqual(pong, peer:call(Strict, net_adm, ping, [NodeF], ?CALL_MS)),
    ?assertEqual(
        ?QUIC_DIST_ALPN_V2, peer:call(Strict, ?MODULE, negotiated_alpn, [NodeF], ?CALL_MS)
    ).

recv_stream0(Conn, Acc, Timeout) ->
    receive
        {quic, Conn, {stream_data, 0, Data, _Fin}} ->
            NewAcc = <<Acc/binary, Data/binary>>,
            case byte_size(NewAcc) >= 3 of
                true -> NewAcc;
                false -> recv_stream0(Conn, NewAcc, Timeout)
            end
    after Timeout ->
        ct:fail({stream0_recv_timeout, Acc})
    end.

legacy_unframed_server_loop(Conn, Parent) ->
    receive
        {quic, Conn, {connected, #{alpn := ?QUIC_DIST_ALPN}}} ->
            legacy_unframed_server_wait_name(Conn, Parent)
    after 5000 ->
        quic:close(Conn, normal)
    end.

legacy_unframed_server_wait_name(Conn, Parent) ->
    receive
        {quic, Conn, {stream_data, 0, SendName, _}} ->
            %% Reply with raw unframed "sok", then raw unframed challenge ($N).
            ok = quic:send_data(Conn, 0, <<"sok">>, false),
            timer:sleep(20),
            SrvName = <<"legacy_srv@127.0.0.1">>,
            %% Echo back flags from client send_name (bytes 1..8) if present.
            Flags =
                case SendName of
                    <<$N, F:64, _/binary>> -> F;
                    _ -> 0
                end,
            Challenge = <<$N, Flags:64, 12345:32, 1:32, (byte_size(SrvName)):16, SrvName/binary>>,
            ok = quic:send_data(Conn, 0, Challenge, false),
            receive
                {quic, Conn, {stream_data, 0, Reply, _}} ->
                    Parent ! {legacy_srv_verified, SendName, Reply},
                    quic:close(Conn, normal)
            after 5000 ->
                quic:close(Conn, normal)
            end
    after 5000 ->
        quic:close(Conn, normal)
    end.

load_pem_creds(#{cert := CertFile, key := KeyFile}) ->
    {ok, CertPem} = file:read_file(CertFile),
    {ok, KeyPem} = file:read_file(KeyFile),
    [{'Certificate', CertDer, _}] = public_key:pem_decode(CertPem),
    [{KeyType, KeyDerBin, not_encrypted}] = public_key:pem_decode(KeyPem),
    {CertDer, public_key:der_decode(KeyType, KeyDerBin)}.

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

%% Negotiated ALPN on the active QUIC distribution connection to Node.
negotiated_alpn(Node) ->
    {ok, Ctrl} = quic_dist:get_controller(Node),
    {_StateName, State} = sys:get_state(Ctrl),
    Conn = element(2, State),
    {_ConnState, #{alpn := Alpn}} = quic_connection:get_state(Conn),
    Alpn.

%% Keep the caller alive across set_connect_options and net_adm:ping so
%% the lazily created quic_dist_connect_opts ETS table stays owned.
ping_with_connect_opts(Node, Opts) ->
    ok = quic_dist:set_connect_options(Node, Opts),
    net_adm:ping(Node).
