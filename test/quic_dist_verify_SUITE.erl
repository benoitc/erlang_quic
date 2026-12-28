%%% -*- erlang -*-
%%%
%%% With `{verify, verify_peer}' and a `cacert_file', QUIC distribution
%%% authenticates both nodes by certificate: two nodes whose certificates
%%% chain to the configured CA connect, and a node whose CA is unrelated
%%% is refused. Each node also holds the other's certificate to the host
%%% part of its node name, whichever of them dialed.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_dist_verify_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([all/0, suite/0, init_per_suite/1, end_per_suite/1]).
-export([trusted_nodes_connect/1, untrusted_node_is_refused/1]).
-export([dialing_node_named_for_another_host_is_refused/1, dynamic_name_is_held_to_certificate/1]).

suite() ->
    [{timetrap, {minutes, 3}}].

all() ->
    [
        trusted_nodes_connect,
        untrusted_node_is_refused,
        dialing_node_named_for_another_host_is_refused,
        dynamic_name_is_held_to_certificate
    ].

init_per_suite(Config) ->
    Dir = filename:join(?config(priv_dir, Config), "verify_certs"),
    case make_certs(Dir) of
        ok -> [{cert_dir, Dir} | Config];
        {error, Reason} -> {skip, Reason}
    end.

end_per_suite(_Config) ->
    ok.

trusted_nodes_connect(Config) ->
    ?assertEqual(pong, ping_with_ca(Config, "ca.pem")).

untrusted_node_is_refused(Config) ->
    ?assertEqual(pang, ping_with_ca(Config, "other_ca.pem")).

%% A node whose CA-signed certificate names another host dials one whose
%% certificate is right; the accepting node refuses it.
dialing_node_named_for_another_host_is_refused(Config) ->
    Dir = ?config(cert_dir, Config),
    F = fun(Name) -> filename:join(Dir, Name) end,
    Args = ["-quic_dist_verify", "verify_peer", "-quic_dist_cacert", F("ca.pem")],
    Node = #{cert => F("node.pem"), key => F("node_key.pem")},
    Other = #{cert => F("other_host.pem"), key => F("other_host_key.pem")},
    {ok, [#{peer := A, node := NodeA, port := PortA}] = PeersA} =
        quic_dist_peer:start("verify_host", 1, Node, Args),
    {ok, [#{peer := B, node := NodeB}] = PeersB} =
        quic_dist_peer:start("verify_other", 1, Other, Args),
    try
        ok = peer:call(B, quic_discovery_static, register, [NodeA, {{127, 0, 0, 1}, PortA}]),
        ?assertEqual(pang, peer:call(B, net_adm, ping, [NodeA], 30000)),
        ?assertNot(lists:member(NodeB, peer:call(A, erlang, nodes, [])))
    after
        quic_dist_peer:stop(PeersA ++ PeersB)
    end.

%% A node asking for a dynamic name sends the host it wants in it. The
%% accepting node holds its certificate to that host.
dynamic_name_is_held_to_certificate(Config) ->
    Dir = ?config(cert_dir, Config),
    F = fun(Name) -> filename:join(Dir, Name) end,
    Args = ["-quic_dist_verify", "verify_peer", "-quic_dist_cacert", F("ca.pem")],
    Node = #{cert => F("node.pem"), key => F("node_key.pem")},
    Other = #{cert => F("other_host.pem"), key => F("other_host_key.pem")},
    {ok, [#{node := NodeA, port := PortA}] = PeersA} =
        quic_dist_peer:start("verify_dynamic", 1, Node, Args),
    try
        ?assertEqual(false, dynamic_connect("other.example", Other, Args, NodeA, PortA)),
        ?assertEqual(true, dynamic_connect("127.0.0.1", Node, Args, NodeA, PortA))
    after
        quic_dist_peer:stop(PeersA)
    end.

dynamic_connect(Host, #{cert := Cert, key := Key}, Args, Node, Port) ->
    {ok, Socket} = gen_udp:open(0, [{ip, {127, 0, 0, 1}}]),
    {ok, OwnPort} = inet:port(Socket),
    ok = gen_udp:close(Socket),
    {ok, Peer, _} = peer:start(#{
        name => undefined,
        host => Host,
        longnames => true,
        connection => standard_io,
        args =>
            [
                "-proto_dist",
                "quic",
                "-epmd_module",
                "quic_epmd",
                "-start_epmd",
                "false",
                "-quic_dist_port",
                integer_to_list(OwnPort),
                "-quic_dist_cert",
                Cert,
                "-quic_dist_key",
                Key,
                "-setcookie",
                atom_to_list(erlang:get_cookie())
            ] ++ Args ++ lists:append([["-pa", P] || P <- code:get_path()])
    }),
    try
        {ok, _} = peer:call(Peer, application, ensure_all_started, [quic]),
        ok = peer:call(Peer, quic_discovery_static, register, [Node, {{127, 0, 0, 1}, Port}]),
        peer:call(Peer, net_kernel, connect_node, [Node], 30000)
    after
        peer:stop(Peer)
    end.

%% Two nodes with the CA-signed node certificate, each trusting CAFile;
%% the first pings the second.
ping_with_ca(Config, CAFile) ->
    Dir = ?config(cert_dir, Config),
    Certs = #{cert => filename:join(Dir, "node.pem"), key => filename:join(Dir, "node_key.pem")},
    Args = ["-quic_dist_verify", "verify_peer", "-quic_dist_cacert", filename:join(Dir, CAFile)],
    {ok, [#{peer := A}, #{node := B}] = Peers} = quic_dist_peer:start("verify", 2, Certs, Args),
    try
        peer:call(A, net_adm, ping, [B], 30000)
    after
        quic_dist_peer:stop(Peers)
    end.

%% A CA, the node certificates it signs for 127.0.0.1 and for another
%% host, and an unrelated CA.
make_certs(Dir) ->
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    F = fun(Name) -> filename:join(Dir, Name) end,
    Ext = F("san.ext"),
    ok = file:write_file(Ext, <<"subjectAltName=IP:127.0.0.1\n">>),
    OtherExt = F("other_san.ext"),
    ok = file:write_file(OtherExt, <<"subjectAltName=DNS:elsewhere.example\n">>),
    Cmds = [
        io_lib:format(
            "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Dist CA' "
            "-keyout ~s -out ~s",
            [F("ca_key.pem"), F("ca.pem")]
        ),
        io_lib:format(
            "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Other CA' "
            "-keyout ~s -out ~s",
            [F("other_ca_key.pem"), F("other_ca.pem")]
        ),
        io_lib:format(
            "openssl req -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' -keyout ~s -out ~s",
            [F("node_key.pem"), F("node.csr")]
        ),
        io_lib:format(
            "openssl x509 -req -in ~s -CA ~s -CAkey ~s -CAcreateserial -days 1 "
            "-extfile ~s -out ~s",
            [F("node.csr"), F("ca.pem"), F("ca_key.pem"), Ext, F("node.pem")]
        ),
        io_lib:format(
            "openssl req -newkey rsa:2048 -nodes -subj '/CN=elsewhere' -keyout ~s -out ~s",
            [F("other_host_key.pem"), F("other_host.csr")]
        ),
        io_lib:format(
            "openssl x509 -req -in ~s -CA ~s -CAkey ~s -CAcreateserial -days 1 "
            "-extfile ~s -out ~s",
            [F("other_host.csr"), F("ca.pem"), F("ca_key.pem"), OtherExt, F("other_host.pem")]
        )
    ],
    lists:foreach(fun(C) -> os:cmd(lists:flatten(C) ++ " 2>/dev/null") end, Cmds),
    case
        lists:all(fun(N) -> filelib:is_file(F(N)) end, [
            "ca.pem", "other_ca.pem", "node.pem", "other_host.pem"
        ])
    of
        true -> ok;
        false -> {error, openssl_failed}
    end.
