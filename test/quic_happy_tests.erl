%%% -*- erlang -*-
%%%
%%% Tests for Happy Eyeballs (quic_happy): pure address ordering/parsing
%%% and end-to-end racing against an in-process echo server.

-module(quic_happy_tests).

-include_lib("eunit/include/eunit.hrl").

%% Remote helpers invoked on unsupervised peer nodes.
-export([
    run_unsupervised_connect/1,
    run_unsupervised_caller_death/0
]).

%%====================================================================
%% Pure helpers
%%====================================================================

interleave_test() ->
    ?assertEqual([a, c, b, d], quic_happy:interleave([a, b], [c, d])),
    ?assertEqual([a], quic_happy:interleave([a], [])),
    ?assertEqual([c], quic_happy:interleave([], [c])),
    ?assertEqual([a, d, b, c], quic_happy:interleave([a, b, c], [d])),
    ?assertEqual([], quic_happy:interleave([], [])).

parse_host_test() ->
    ?assertEqual({literal, {0, 0, 0, 0, 0, 0, 0, 1}}, quic_happy:parse_host(<<"[::1]">>)),
    ?assertEqual({literal, {0, 0, 0, 0, 0, 0, 0, 1}}, quic_happy:parse_host("::1")),
    ?assertEqual({literal, {127, 0, 0, 1}}, quic_happy:parse_host("127.0.0.1")),
    ?assertEqual({literal, {127, 0, 0, 1}}, quic_happy:parse_host({127, 0, 0, 1})),
    ?assertEqual({name, "example.com"}, quic_happy:parse_host(<<"example.com">>)).

%%====================================================================
%% End-to-end
%%====================================================================

%% happy_eyeballs => false keeps the immediate async return and still
%% connects (IPv4-first single resolve).
he_disabled_async_test_() ->
    {timeout, 30, fun he_disabled_async/0}.

he_disabled_async() ->
    {ok, Srv} = quic_test_echo_server:start(#{}),
    try
        #{port := Port} = Srv,
        Opts = maps:put(happy_eyeballs, false, quic_test_echo_server:client_opts()),
        {ok, Conn} = quic:connect("localhost", Port, Opts, self()),
        try
            ?assert(is_pid(Conn)),
            receive
                {quic, Conn, {connected, _}} -> ok
            after 5000 -> ?assert(false)
            end
        after
            quic:safe_close(Conn)
        end
    after
        quic_test_echo_server:stop(Srv)
    end.

%% An IP-tuple host takes the direct path and connects.
tuple_host_test_() ->
    {timeout, 30, fun tuple_host/0}.

tuple_host() ->
    {ok, Srv} = quic_test_echo_server:start(#{}),
    try
        #{port := Port} = Srv,
        {ok, Conn} = quic:connect(
            {127, 0, 0, 1}, Port, quic_test_echo_server:client_opts(), self()
        ),
        try
            receive
                {quic, Conn, {connected, _}} -> ok
            after 5000 -> ?assert(false)
            end
        after
            quic:safe_close(Conn)
        end
    after
        quic_test_echo_server:stop(Srv)
    end.

%% Dual-stack "localhost" races; with the server only on IPv6, the IPv6
%% attempt wins and the connection's peer is the v6 loopback.
he_ipv6_winner_test_() ->
    {timeout, 30, fun he_ipv6_winner/0}.

he_ipv6_winner() ->
    case ipv6_available() of
        false ->
            ok;
        true ->
            {ok, Srv} = quic_test_echo_server:start(#{
                extra_socket_opts => [{ip, {0, 0, 0, 0, 0, 0, 0, 1}}]
            }),
            try
                #{port := Port} = Srv,
                {ok, Conn} = quic:connect(
                    "localhost", Port, quic_test_echo_server:client_opts(), self()
                ),
                try
                    receive
                        {quic, Conn, {connected, _}} -> ok
                    after 5000 -> ?assert(false)
                    end,
                    {ok, {PeerIP, _}} = quic:peername(Conn),
                    ?assertEqual(8, tuple_size(PeerIP))
                after
                    quic:safe_close(Conn)
                end
            after
                quic_test_echo_server:stop(Srv)
            end
    end.

%% A supervised Happy Eyeballs winner is linked to quic_conn_sup, not the
%% caller, so it must close via owner-monitoring when its owner dies.
he_winner_dies_with_owner_test_() ->
    {timeout, 30, fun he_winner_dies_with_owner/0}.

he_winner_dies_with_owner() ->
    case ipv6_available() of
        false ->
            ok;
        true ->
            do_he_winner_dies_with_owner()
    end.

do_he_winner_dies_with_owner() ->
    %% Server on ::1 so the IPv6-first attempt (tried first) wins immediately:
    %% "localhost" still resolves to two addresses, so the winner goes through
    %% the supervised race rather than the caller-linked fast path.
    {ok, Srv} = quic_test_echo_server:start(#{
        extra_socket_opts => [{ip, {0, 0, 0, 0, 0, 0, 0, 1}}]
    }),
    try
        #{port := Port} = Srv,
        Tester = self(),
        Owner = spawn(fun() ->
            {ok, Conn} = quic:connect(
                "localhost", Port, quic_test_echo_server:client_opts(), self()
            ),
            receive
                {quic, Conn, {connected, _}} -> ok
            after 5000 -> ok
            end,
            Tester ! {conn, self(), Conn},
            receive
                stop -> ok
            end
        end),
        Conn =
            receive
                {conn, Owner, C} -> C
            after 10000 -> error(no_conn)
            end,
        ?assert(is_process_alive(Conn)),
        %% The winner is a supervised child, not linked to the owner.
        ?assert(
            lists:member(Conn, [P || {_, P, _, _} <- supervisor:which_children(quic_conn_sup)])
        ),
        MRef = erlang:monitor(process, Conn),
        exit(Owner, kill),
        receive
            {'DOWN', MRef, process, Conn, _} -> ok
        after 5000 -> error(winner_not_killed_with_owner)
        end
    after
        quic_test_echo_server:stop(Srv)
    end.

%% Regression (#188): owner events an attempt delivers before it reports
%% `connected' (a server that sends its HTTP/3 SETTINGS in the same flight as
%% the handshake) used to be discarded by the coordinator's catch-all receive,
%% so the H3 layer never saw SETTINGS and its connect timed out.
he_pre_connected_backlog_test_() ->
    {timeout, 30, fun he_pre_connected_backlog/0}.

he_pre_connected_backlog() ->
    {ok, _} = application:ensure_all_started(quic),
    Before = conn_children(),
    %% Dead port: the attempt stays in the handshake, so it is alive and
    %% tracked while we drive the coordinator.
    {ok, Coord} = quic_happy:start_coordinator(#{
        addrs => [{{127, 0, 0, 1}, inet}],
        port => 1,
        opts => #{verify => false},
        owner => self(),
        caller => self(),
        delay => 100,
        timeout => 10000
    }),
    try
        Attempt = wait_new_child(Before, 50),
        Early = {quic, Attempt, {stream_data, 3, <<"early-settings">>, false}},
        Coord ! Early,
        Coord ! {quic, Attempt, {connected, #{}}},
        receive
            Early -> ok
        after 5000 -> error(pre_connected_backlog_lost)
        end,
        receive
            {quic_happy_result, Coord, Result} -> ?assertEqual({ok, Attempt}, Result)
        after 5000 -> error(no_result)
        end,
        quic:safe_close(Attempt)
    after
        exit(Coord, kill)
    end.

%% An attempt that reports why it gave up (a rejected certificate, a peer
%% close) hands that reason to the caller once the race is exhausted, instead
%% of the bare `all_attempts_failed'.
he_reports_attempt_error_test_() ->
    {timeout, 30, fun he_reports_attempt_error/0}.

he_reports_attempt_error() ->
    {ok, _} = application:ensure_all_started(quic),
    Reason = {certificate_invalid, {hostname_mismatch, <<"example.com">>}},
    Before = conn_children(),
    {ok, Coord} = quic_happy:start_coordinator(#{
        addrs => [{{127, 0, 0, 1}, inet}],
        port => 1,
        opts => #{verify => false},
        owner => self(),
        caller => self(),
        delay => 100,
        timeout => 10000
    }),
    try
        Attempt = wait_new_child(Before, 50),
        Coord ! {quic, Attempt, {error, Reason}},
        exit(Attempt, kill),
        receive
            {quic_happy_result, Coord, Result} -> ?assertEqual({error, Reason}, Result)
        after 5000 -> error(no_result)
        end
    after
        exit(Coord, kill)
    end.

conn_children() ->
    [P || {_, P, _, _} <- supervisor:which_children(quic_conn_sup), is_pid(P)].

wait_new_child(_Before, 0) ->
    error(no_attempt_started);
wait_new_child(Before, N) ->
    case conn_children() -- Before of
        [Pid | _] ->
            Pid;
        [] ->
            timer:sleep(20),
            wait_new_child(Before, N - 1)
    end.

%% No server: every raced attempt fails, connect returns an error within
%% the (shortened) overall timeout rather than hanging or dialing localhost.
he_all_fail_test_() ->
    {timeout, 30, fun he_all_fail/0}.

he_all_fail() ->
    {ok, _} = application:ensure_all_started(quic),
    DeadPort = 1,
    Opts = #{
        verify => false,
        happy_eyeballs => true,
        connection_attempt_delay => 100,
        connect_timeout => 800
    },
    Result = quic:connect("localhost", DeadPort, Opts, self()),
    ?assertMatch({error, _}, Result).

ipv6_available() ->
    case gen_udp:open(0, [binary, inet6, {ip, {0, 0, 0, 0, 0, 0, 0, 1}}]) of
        {ok, S} ->
            gen_udp:close(S),
            true;
        {error, _} ->
            false
    end.

%% The name being connected to is the one checked against the
%% certificate unless `server_name' overrides it. An options map built
%% from defaults can carry `server_name => undefined', which is no
%% override: the check would otherwise fall to the resolved address.
unset_server_name_keeps_the_host_name_test() ->
    ?assertEqual(#{server_name => <<"example.com">>}, quic_happy:with_sni(#{}, "example.com")),
    ?assertEqual(
        #{server_name => <<"example.com">>},
        quic_happy:with_sni(#{server_name => undefined}, "example.com")
    ),
    ?assertEqual(
        #{server_name => <<"other.example">>},
        quic_happy:with_sni(#{server_name => <<"other.example">>}, "example.com")
    ).

%%====================================================================
%% Unsupervised fallback (quic application / supervisors not started)
%%====================================================================

%% When quic_happy_sup and quic_conn_sup are not running (early-boot
%% -proto_dist quic or standalone quic:connect/4), racing a multi-address
%% hostname succeeds without crashing with noproc, and the winning
%% connection still closes when its owner dies.
unsupervised_multi_addr_connect_test_() ->
    {timeout, 60, fun unsupervised_multi_addr_connect/0}.

unsupervised_multi_addr_connect() ->
    {ok, Srv} = quic_test_echo_server:start(#{
        extra_socket_opts => [{ip, {127, 0, 0, 1}}]
    }),
    try
        #{port := Port} = Srv,
        with_unsupervised_peer(fun(Peer) ->
            ?assertEqual(
                ok, peer:call(Peer, ?MODULE, run_unsupervised_connect, [Port], 30000)
            )
        end)
    after
        quic_test_echo_server:stop(Srv)
    end.

%% If the caller dies mid-race in unsupervised fallback mode, the
%% coordinator and all in-flight connection attempts must exit promptly
%% instead of leaking until connect_timeout.
unsupervised_caller_death_cleans_up_test_() ->
    {timeout, 60, fun unsupervised_caller_death_cleans_up/0}.

unsupervised_caller_death_cleans_up() ->
    with_unsupervised_peer(fun(Peer) ->
        ?assertEqual(
            ok, peer:call(Peer, ?MODULE, run_unsupervised_caller_death, [], 30000)
        )
    end).

run_unsupervised_connect(Port) ->
    undefined = whereis(quic_sup),
    undefined = whereis(quic_happy_sup),
    undefined = whereis(quic_conn_sup),
    register_dual_host("dual.test"),
    Opts = #{
        verify => false,
        alpn => [<<"echo">>],
        connection_attempt_delay => 50,
        connect_timeout => 5000
    },
    Parent = self(),
    Owner = spawn(fun() ->
        {ok, Conn} = quic:connect("dual.test", Port, Opts, self()),
        receive
            {quic, Conn, {connected, _}} -> ok
        after 5000 -> exit(connect_timeout)
        end,
        Parent ! {connected_conn, self(), Conn},
        receive
            stop -> ok
        end
    end),
    Conn =
        receive
            {connected_conn, Owner, C} -> C
        after 10000 -> error(no_conn)
        end,
    true = is_process_alive(Conn),
    MRef = erlang:monitor(process, Conn),
    exit(Owner, kill),
    receive
        {'DOWN', MRef, process, Conn, _} -> ok
    after 5000 ->
        error(unsupervised_winner_not_closed_on_owner_down)
    end.

run_unsupervised_caller_death() ->
    undefined = whereis(quic_sup),
    undefined = whereis(quic_happy_sup),
    undefined = whereis(quic_conn_sup),
    register_dual_host("dual.test"),
    Opts = #{
        verify => false,
        alpn => [<<"echo">>],
        connection_attempt_delay => 50,
        connect_timeout => 30000
    },
    Caller = spawn(fun() ->
        _ = quic:connect("dual.test", 1, Opts, self()),
        ok
    end),
    {Coords, Conns} = wait_for_race_procs(100),
    true = (Coords =/= []),
    true = (Conns =/= []),
    Mons = [{P, erlang:monitor(process, P)} || P <- Coords ++ Conns],
    exit(Caller, kill),
    lists:foreach(
        fun({P, Ref}) ->
            receive
                {'DOWN', Ref, process, P, _} -> ok
            after 2000 ->
                error({leaked_process, P})
            end
        end,
        Mons
    ),
    ok.

register_dual_host(Name) ->
    ok = inet_db:set_lookup([file]),
    ok = inet_db:add_host({127, 0, 0, 1}, [Name]),
    ok = inet_db:add_host({127, 0, 0, 2}, [Name]),
    {ok, [_, _]} = inet:getaddrs(Name, inet),
    ok.

wait_for_race_procs(0) ->
    {procs_by_init({quic_happy, coordinator_entry, 1}), procs_by_init({quic_connection, init, 1})};
wait_for_race_procs(N) ->
    Coords = procs_by_init({quic_happy, coordinator_entry, 1}),
    Conns = procs_by_init({quic_connection, init, 1}),
    case {Coords, Conns} of
        {[_ | _], [_ | _]} ->
            {Coords, Conns};
        _ ->
            timer:sleep(20),
            wait_for_race_procs(N - 1)
    end.

procs_by_init(MFA) ->
    [P || P <- processes(), proc_lib:translate_initial_call(P) =:= MFA].

with_unsupervised_peer(Fun) ->
    Lib = code:lib_dir(quic),
    Idna = filename:dirname(code:which(idna)),
    Args = ["-pa", filename:join(Lib, "ebin"), "-pa", Idna, "-pa", filename:join(Lib, "test")],
    {ok, Peer, _} = peer:start(#{connection => standard_io, args => Args}),
    try
        Fun(Peer)
    after
        peer:stop(Peer)
    end.
