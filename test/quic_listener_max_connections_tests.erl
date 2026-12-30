%%% -*- erlang -*-
%%%
%%% `max_connections' is a number of connections, however many
%%% connection IDs each has (RFC 9000 Section 5.1.1), across the
%%% listeners of a pool, and a connection that is gone leaves the count.

-module(quic_listener_max_connections_tests).

-include_lib("eunit/include/eunit.hrl").

-define(MAX, 6).

limit_counts_connections_test_() ->
    [
        {timeout, 30, fun() -> limit_counts_connections(Pool, Limit) end}
     || Pool <- [1, 2], Limit <- [2, 8]
    ].

limit_counts_connections(Pool, CidLimit) ->
    with_server(#{pool_size => Pool}, fun(Port) ->
        Opts = #{active_connection_id_limit => CidLimit},
        Conns = [connected(Port, Opts) || _ <- lists:seq(1, ?MAX)],
        ?assertEqual(ok, wait_counts({0, ?MAX})),
        ?assertMatch({closed, _}, connect(Port, Opts)),
        [First | Rest] = Conns,
        quic:close(First, normal),
        ?assertEqual(ok, wait_counts({0, ?MAX - 1})),
        Again = connected(Port, Opts),
        [quic:close(C, normal) || C <- [Again | Rest]],
        ?assertEqual(ok, wait_counts({0, 0}))
    end).

killed_connection_leaves_the_count_test_() ->
    {timeout, 30, fun() ->
        with_server(#{}, fun(Port) ->
            _ = [connected(Port, #{}) || _ <- [1, 2]],
            ?assertEqual(ok, wait_counts({0, 2})),
            {ok, Servers} = quic:get_server_connections(?MODULE),
            [exit(S, kill) || S <- Servers],
            ?assertEqual(ok, wait_counts({0, 0}))
        end)
    end}.

declined_connection_leaves_the_count_test_() ->
    {timeout, 30, fun() ->
        Decline = fun(_Conn) -> {error, no} end,
        with_server(#{connection_handler => Decline}, fun(Port) ->
            ?assertMatch({closed, _}, connect(Port, #{})),
            ?assertEqual(ok, wait_counts({0, 0}))
        end)
    end}.

gone_pool_listener_leaves_the_count_test_() ->
    [
        {timeout, 30, fun() -> gone_pool_listener_leaves_the_count(Stop) end}
     || Stop <- [fun quic_listener:stop/1, fun(L) -> exit(L, kill) end]
    ].

gone_pool_listener_leaves_the_count(Stop) ->
    with_server(#{pool_size => 2}, fun(Port) ->
        _ = [connected(Port, #{}) || _ <- lists:seq(1, 4)],
        ?assertEqual(ok, wait_counts({0, 4})),
        {ok, #{pid := Sup}} = quic_server_registry:lookup(?MODULE),
        lists:foreach(Stop, quic_listener_sup:get_listeners(Sup)),
        ?assertEqual(ok, wait_counts({0, 0}))
    end).

%% With `replace_waiting' a new client takes the place of the connection
%% that has waited longest, never that of an admitted one, and is refused
%% when all are admitted.
the_longest_waiting_gives_way_test_() ->
    {timeout, 30, fun() ->
        with_server(#{replace_waiting => true}, fun(Port) ->
            Pairs = [connected_pair(Port) || _ <- lists:seq(1, ?MAX)],
            [{Kept, Admitted}, {Oldest, OldestServer}, {Second, _} | Rest] = Pairs,
            ok = quic_connection:release_credit(Admitted),
            _ = sys:get_state(Admitted),
            {New, NewServer} = connected_pair(Port),
            ?assertEqual(ok, gone(Oldest)),
            ?assertNot(lists:member(OldestServer, server_connections())),
            ?assertEqual(ok, wait_counts({0, ?MAX})),
            {Newer, NewerServer} = connected_pair(Port),
            ?assertEqual(ok, gone(Second)),
            Left = [S || {_, S} <- Rest] ++ [NewServer, NewerServer],
            [quic_connection:release_credit(S) || S <- Left],
            [sys:get_state(S) || S <- Left],
            ?assertMatch({closed, _}, connect(Port, #{})),
            ?assert(lists:member(Admitted, server_connections())),
            [quic:close(C, normal) || C <- [Kept, New, Newer | [C || {C, _} <- Rest]]]
        end)
    end}.

connected_pair(Port) ->
    Before = server_connections(),
    Conn = connected(Port, #{}),
    [Server] = server_connections() -- Before,
    {Conn, Server}.

server_connections() ->
    {ok, Servers} = quic:get_server_connections(?MODULE),
    Servers.

gone(Conn) ->
    receive
        {quic, Conn, {closed, _}} -> ok
    after 5000 -> still_open
    end.

with_server(Extra, Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Opts = #{cert => Cert, key => Key, alpn => [<<"echo">>], max_connections => ?MAX},
    {ok, _} = quic:start_server(?MODULE, 0, maps:merge(Opts, Extra)),
    {ok, Port} = quic:get_server_port(?MODULE),
    try
        Fun(Port)
    after
        quic:stop_server(?MODULE)
    end.

connected(Port, Opts) ->
    {connected, Conn} = connect(Port, Opts),
    Conn.

connect(Port, Opts) ->
    {ok, Conn} = quic:connect(
        <<"127.0.0.1">>, Port, Opts#{verify => false, alpn => [<<"echo">>]}, self()
    ),
    receive
        {quic, Conn, {connected, _}} -> {connected, Conn};
        {quic, Conn, {closed, Reason}} -> {closed, Reason}
    after 5000 -> timeout
    end.

%% {Unvalidated, Validated}
wait_counts(Expected) ->
    wait_counts(Expected, 250).

wait_counts(Expected, Tries) ->
    case {size_of(quic_unvalidated), size_of(quic_validated)} of
        Expected ->
            ok;
        Counts when Tries =:= 0 ->
            {still, Counts};
        _ ->
            timer:sleep(20),
            wait_counts(Expected, Tries - 1)
    end.

size_of(Name) ->
    lists:sum([ets:info(T, size) || T <- ets:all(), ets:info(T, name) =:= Name]).
