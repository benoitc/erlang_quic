%%% -*- erlang -*-
%%%
%%% Connections whose client address is not yet validated (RFC 9000
%%% Section 8.1) are bounded: past the bound a client without a token
%%% gets a Retry, and such connections do not hold `max_connections'
%%% slots against clients with a validated address.
%%%
%%% `address_validation' may also be a fun that the listener asks, for an
%%% Initial without a valid token, whether to send a Retry.

-module(quic_listener_unvalidated_tests).

-export([log/2]).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

busy_listener_sends_retry_test_() ->
    {timeout, 30, fun busy_listener_sends_retry/0}.

busy_listener_sends_retry() ->
    with_server(#{max_unvalidated_connections => 2}, fun(Name, Sock, Port) ->
        [I1, I2, I3] = [client_initial() || _ <- lists:seq(1, 3)],
        send(Sock, Port, I1),
        send(Sock, Port, I2),
        ?assertMatch([_, _], wait_connections(Name, 2)),
        send(Sock, Port, I3),
        ?assertEqual(retry, await_retry(Sock, scid(I3))),
        ?assertMatch([_, _], wait_connections(Name, 2))
    end).

unvalidated_connections_do_not_lock_out_test_() ->
    {timeout, 30, fun unvalidated_connections_do_not_lock_out/0}.

unvalidated_connections_do_not_lock_out() ->
    with_server(#{max_connections => 2}, fun(Name, Sock, Port) ->
        send(Sock, Port, client_initial()),
        send(Sock, Port, client_initial()),
        ?assertMatch([_, _], wait_connections(Name, 2)),
        {ok, Conn} = quic:connect(<<"127.0.0.1">>, Port, client_opts(), self()),
        Result =
            receive
                {quic, Conn, {connected, _}} -> connected;
                {quic, Conn, {closed, Reason}} -> {closed, Reason}
            after 5000 -> timeout
            end,
        _ = quic:close(Conn, normal),
        ?assertEqual(connected, Result)
    end).

validated_connection_leaves_the_count_test_() ->
    {timeout, 30, fun validated_connection_leaves_the_count/0}.

validated_connection_leaves_the_count() ->
    with_server(#{max_unvalidated_connections => 1}, fun(Name, Sock, Port) ->
        {ok, Conn} = quic:connect(<<"127.0.0.1">>, Port, client_opts(), self()),
        receive
            {quic, Conn, {connected, _}} -> ok
        after 5000 -> error(not_connected)
        end,
        ok = wait_unvalidated(0, 100),
        Initial = client_initial(),
        send(Sock, Port, Initial),
        ?assertMatch([_, _], wait_connections(Name, 2)),
        ?assertEqual(none, await_retry(Sock, scid(Initial))),
        _ = quic:close(Conn, normal)
    end).

%% The listeners of a pool share max_connections, so they share the
%% unvalidated count too: connections one listener started do not hold
%% the cap against a validated client of another.
pool_shares_unvalidated_count_test_() ->
    {timeout, 30, fun pool_shares_unvalidated_count/0}.

pool_shares_unvalidated_count() ->
    Test = self(),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    {ok, Sup} = quic_listener_sup:start_link(0, #{
        cert => Cert,
        key => Key,
        alpn => [<<"echo">>],
        pool_size => 2,
        max_connections => 2,
        connection_handler => fun(Conn, _DCID) ->
            Test ! {conn, Conn},
            {ok, Test}
        end
    }),
    unlink(Sup),
    [A, B] = quic_listener_sup:get_listeners(Sup),
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}]),
    {ok, LocalPort} = inet:port(Sock),
    try
        %% Both Initials go to listener A: its socket is
        %% #listener_state.socket, and both listeners share the port.
        Socket = element(3, sys:get_state(A)),
        ?assert(is_port(Socket)),
        [A ! {udp, Socket, {127, 0, 0, 1}, LocalPort, client_initial()} || _ <- [1, 2]],
        [
            receive
                {conn, _} -> ok
            after 5000 -> error(no_connection)
            end
         || _ <- [1, 2]
        ],
        ?assertNot(quic_listener:connection_limit_reached(true, sys:get_state(B))),
        ?assert(quic_listener:connection_limit_reached(false, sys:get_state(B)))
    after
        gen_udp:close(Sock),
        quic_listener_sup:stop(Sup)
    end.

never_policy_accepts_retry_token_test() ->
    Secret = binary:copy(<<7>>, 32),
    Addr = {{127, 0, 0, 1}, 40000},
    Token = quic_address_token:encode_retry(
        Secret, Addr, <<"odcid123">>, erlang:system_time(millisecond)
    ),
    DCID = <<"retried1">>,
    SCID = <<"client01">>,
    Initial =
        <<16#C0, ?QUIC_VERSION_1:32, (byte_size(DCID)), DCID/binary, (byte_size(SCID)), SCID/binary,
            (quic_varint:encode(byte_size(Token)))/binary, Token/binary, 0, 0>>,
    ?assertEqual(
        {spawn_validated, <<"odcid123">>, DCID},
        quic_listener:decide_address_validation(
            Initial, ?QUIC_VERSION_1, Addr, Secret, never, 600000, quic_address_token:new_used([])
        )
    ).

%%====================================================================
%% address_validation as a fun
%%====================================================================

-define(SECRET, binary:copy(<<7>>, 32)).
-define(ADDR, {{127, 0, 0, 1}, 40000}).
-define(MAX_AGE, 600000).

decision_fun_gets_the_peer_address_test() ->
    Self = self(),
    Fun = fun(Addr) ->
        Self ! {asked, Addr},
        true
    end,
    ?assertMatch({send_retry, _, _}, decide(Fun, <<>>)),
    ?assertEqual(
        ?ADDR,
        receive
            {asked, A} -> A
        after 0 -> not_asked
        end
    ).

decision_fun_answer_picks_retry_or_connection_test() ->
    ?assertMatch({send_retry, _, _}, decide(fun(_) -> true end, <<>>)),
    ?assertEqual(spawn_unvalidated, decide(fun(_) -> false end, <<>>)).

%% A token that does not validate is no token: the fun decides.
decision_fun_answers_for_a_bad_token_test() ->
    ?assertMatch({send_retry, _, _}, decide(fun(_) -> true end, <<"not a token">>)),
    ?assertEqual(spawn_unvalidated, decide(fun(_) -> false end, <<"not a token">>)).

%% A valid Retry or NEW_TOKEN token starts a validated connection
%% without asking the fun.
valid_tokens_do_not_ask_the_decision_fun_test() ->
    NotCalled = fun(_) -> error(decision_fun_called) end,
    Now = erlang:system_time(millisecond),
    Retry = quic_address_token:encode_retry(?SECRET, ?ADDR, <<"odcid123">>, Now),
    ?assertEqual({spawn_validated, <<"odcid123">>, <<"retried1">>}, decide(NotCalled, Retry)),
    New = quic_address_token:encode_new_token(?SECRET, ?ADDR, Now),
    ?assertEqual({spawn_validated, <<"retried1">>, undefined}, decide(NotCalled, New)).

%% An Initial whose Token field cannot be read is dropped, as under
%% `always', without asking the fun.
unreadable_token_does_not_ask_the_decision_fun_test() ->
    <<Head:23/binary, _/binary>> = initial(<<>>),
    Overlong = <<Head/binary, 16#7f, 16#ff, 0:(1200 * 8)>>,
    ?assertEqual(
        drop,
        quic_listener:decide_address_validation(
            Overlong,
            ?QUIC_VERSION_1,
            ?ADDR,
            ?SECRET,
            fun(_) -> error(decision_fun_called) end,
            ?MAX_AGE,
            quic_address_token:new_used([])
        )
    ).

only_never_always_or_a_fun_of_one_argument_test_() ->
    [
        ?_assertEqual(ok, quic_listener:validate_address_validation(#{})),
        ?_assertEqual(
            ok, quic_listener:validate_address_validation(#{address_validation => never})
        ),
        ?_assertEqual(
            ok, quic_listener:validate_address_validation(#{address_validation => always})
        ),
        ?_assertEqual(
            ok,
            quic_listener:validate_address_validation(#{address_validation => fun(_) -> true end})
        ),
        ?_assertMatch(
            {error, {bad_address_validation, _}},
            quic_listener:validate_address_validation(#{address_validation => fun(_, _) -> true end})
        ),
        ?_assertMatch(
            {error, {bad_address_validation, sometimes}},
            quic_listener:validate_address_validation(#{address_validation => sometimes})
        )
    ].

decision_fun_sends_retry_only_when_it_says_so_test_() ->
    {timeout, 30, fun decision_fun_sends_retry_only_when_it_says_so/0}.

decision_fun_sends_retry_only_when_it_says_so() ->
    Flag = atomics:new(1, []),
    Decide = fun(_) -> atomics:get(Flag, 1) =:= 1 end,
    with_server(#{address_validation => Decide}, fun(Name, Sock, Port) ->
        Plain = client_initial(),
        send(Sock, Port, Plain),
        ?assertMatch([_], wait_connections(Name, 1)),
        ?assertEqual(none, await_retry(Sock, scid(Plain))),
        atomics:put(Flag, 1, 1),
        Asked = client_initial(),
        send(Sock, Port, Asked),
        ?assertEqual(retry, await_retry(Sock, scid(Asked))),
        ?assertMatch([_], wait_connections(Name, 1))
    end).

%% The client answers the Retry and connects, with a fun that asks for
%% one and with a fun that does not.
client_connects_whatever_the_decision_fun_says_test_() ->
    {timeout, 30, fun client_connects_whatever_the_decision_fun_says/0}.

client_connects_whatever_the_decision_fun_says() ->
    [
        with_server(#{address_validation => fun(_) -> Answer end}, fun(_Name, _Sock, Port) ->
            {ok, Conn} = quic:connect(<<"127.0.0.1">>, Port, client_opts(), self()),
            Result =
                receive
                    {quic, Conn, {connected, _}} -> connected;
                    {quic, Conn, {closed, Reason}} -> {closed, Reason}
                after 5000 -> timeout
                end,
            _ = quic:close(Conn, normal),
            ?assertEqual(connected, Result)
        end)
     || Answer <- [true, false]
    ].

%% A fun that crashes, throws or answers something other than a boolean
%% does not stop the listener; the client gets a Retry.
failing_decision_fun_sends_retry_test_() ->
    {timeout, 30, fun failing_decision_fun_sends_retry/0}.

failing_decision_fun_sends_retry() ->
    Funs = [
        fun(_) -> error(boom) end,
        fun(_) -> exit(boom) end,
        fun(_) -> throw(boom) end,
        fun(_) -> perhaps end
    ],
    [
        with_listener(#{address_validation => Fun}, fun(Listener, Sock, Port) ->
            Initial = client_initial(),
            send(Sock, Port, Initial),
            ?assertEqual(retry, await_retry(Sock, scid(Initial))),
            ?assert(is_process_alive(Listener)),
            %% And the next one is still answered.
            Next = client_initial(),
            send(Sock, Port, Next),
            ?assertEqual(retry, await_retry(Sock, scid(Next))),
            ?assertEqual([], quic_listener:get_connections(Listener))
        end)
     || Fun <- Funs
    ].

%% The failure of the fun is logged, once a second at most, and the log
%% carries neither the client's address nor the stack's arguments.
failing_decision_fun_is_logged_once_a_second_test() ->
    Guarded = quic_listener:guard_decision(fun({_IP, 40000}) -> error({secret, boom}) end),
    {Answers, Logged} = captured(fun() -> [Guarded(?ADDR) || _ <- lists:seq(1, 5)] end),
    ?assertEqual(lists:duplicate(5, true), Answers),
    %% One window, or two when the calls straddle a second boundary.
    ?assert(length(Logged) >= 1 andalso length(Logged) =< 2),
    ?assertMatch(
        [#{what := address_validation_failed, class := error, reason := secret} | _], Logged
    ),
    Text = lists:flatten(io_lib:format("~p", [Logged])),
    ?assertEqual(nomatch, string:find(Text, "40000")),
    ?assertEqual(nomatch, string:find(Text, "boom")).

non_boolean_answer_is_logged_and_counts_as_true_test() ->
    Guarded = quic_listener:guard_decision(fun(_) -> perhaps end),
    {Answer, Logged} = captured(fun() -> Guarded(?ADDR) end),
    ?assert(Answer),
    ?assertMatch([#{what := address_validation_failed, reason := bad_return}], Logged).

log(#{msg := {report, Report}}, #{config := #{pid := Pid}}) ->
    Pid ! {logged, Report},
    ok;
log(_Event, _Config) ->
    ok.

captured(Fun) ->
    Id = list_to_atom(
        "quic_unvalidated_log_" ++ integer_to_list(erlang:unique_integer([positive]))
    ),
    #{level := Primary} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, all),
    ok = logger:add_handler(Id, ?MODULE, #{level => all, config => #{pid => self()}}),
    try
        Result = Fun(),
        {Result, logged()}
    after
        logger:remove_handler(Id),
        logger:set_primary_config(level, Primary)
    end.

logged() ->
    receive
        {logged, #{what := address_validation_failed} = Report} -> [Report | logged()];
        {logged, _} -> logged()
    after 0 -> []
    end.

%% The fun runs in the listener, so a slow one holds the listener up
%% and nothing more: the datagrams that arrive meanwhile wait in the
%% socket's `{active, N}' window and the kernel's buffer, and the
%% listener keeps no state for them.
slow_decision_fun_keeps_no_state_test_() ->
    {timeout, 30, fun slow_decision_fun_keeps_no_state/0}.

slow_decision_fun_keeps_no_state() ->
    Release = atomics:new(1, []),
    Slow = fun(_) ->
        wait_for_flag(Release, 500),
        true
    end,
    with_listener(#{address_validation => Slow, active_n => 20}, fun(Listener, Sock, Port) ->
        Initial = client_initial(),
        [send(Sock, Port, Initial) || _ <- lists:seq(1, 300)],
        timer:sleep(300),
        {message_queue_len, Queued} = process_info(Listener, message_queue_len),
        ?assert(Queued =< 25),
        atomics:put(Release, 1, 1),
        ?assertEqual(retry, await_retry(Sock, scid(Initial))),
        ?assertEqual([], quic_listener:get_connections(Listener))
    end).

wait_for_flag(Flag, Tries) ->
    case atomics:get(Flag, 1) of
        1 ->
            ok;
        _ when Tries =:= 0 ->
            ok;
        _ ->
            timer:sleep(20),
            wait_for_flag(Flag, Tries - 1)
    end.

decide(Policy, Token) ->
    quic_listener:decide_address_validation(
        initial(Token),
        ?QUIC_VERSION_1,
        ?ADDR,
        ?SECRET,
        Policy,
        ?MAX_AGE,
        quic_address_token:new_used([])
    ).

initial(Token) ->
    DCID = <<"retried1">>,
    SCID = <<"client01">>,
    TokenLen = quic_varint:encode(byte_size(Token)),
    <<16#C0, ?QUIC_VERSION_1:32, (byte_size(DCID)), DCID/binary, (byte_size(SCID)), SCID/binary,
        TokenLen/binary, Token/binary, 0, 0>>.

with_listener(Extra, Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Opts = maps:merge(#{cert => Cert, key => Key, alpn => [<<"echo">>], pool_size => 1}, Extra),
    {ok, Sup} = quic_listener_sup:start_link(0, Opts),
    unlink(Sup),
    [Listener] = quic_listener_sup:get_listeners(Sup),
    Port = quic_listener:get_port(Listener),
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}]),
    try
        Fun(Listener, Sock, Port)
    after
        gen_udp:close(Sock),
        quic_listener_sup:stop(Sup)
    end.

with_server(Extra, Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = list_to_atom("quic_unvalidated_" ++ integer_to_list(erlang:unique_integer([positive]))),
    Opts = maps:merge(#{cert => Cert, key => Key, alpn => [<<"echo">>]}, Extra),
    {ok, _} = quic:start_server(Name, 0, Opts),
    {ok, Port} = quic:get_server_port(Name),
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}]),
    try
        Fun(Name, Sock, Port)
    after
        gen_udp:close(Sock),
        quic:stop_server(Name)
    end.

client_opts() ->
    #{verify => false, alpn => [<<"echo">>]}.

send(Sock, Port, Packet) ->
    ok = gen_udp:send(Sock, {127, 0, 0, 1}, Port, Packet).

%% A Retry for the client with this SCID within a second, or none.
await_retry(Sock, SCID) ->
    case gen_udp:recv(Sock, 0, 1000) of
        {ok, {_, _, <<1:1, 1:1, 3:2, _:4, ?QUIC_VERSION_1:32, DL, SCID:DL/binary, _/binary>>}} ->
            retry;
        {ok, _} ->
            await_retry(Sock, SCID);
        {error, timeout} ->
            none
    end.

scid(<<_, _:32, DL, _:DL/binary, SL, SCID:SL/binary, _/binary>>) ->
    SCID.

wait_connections(Name, N) ->
    wait_connections(Name, N, 100).

wait_connections(Name, _N, 0) ->
    {ok, Conns} = quic:get_server_connections(Name),
    lists:usort(Conns);
wait_connections(Name, N, Tries) ->
    {ok, Listed} = quic:get_server_connections(Name),
    case lists:usort(Listed) of
        Conns when length(Conns) =:= N ->
            Conns;
        _ ->
            timer:sleep(20),
            wait_connections(Name, N, Tries - 1)
    end.

wait_unvalidated(N, 0) ->
    {timeout, unvalidated_sizes(), N};
wait_unvalidated(N, Tries) ->
    case unvalidated_sizes() of
        [N] ->
            ok;
        _ ->
            timer:sleep(20),
            wait_unvalidated(N, Tries - 1)
    end.

unvalidated_sizes() ->
    [ets:info(T, size) || T <- ets:all(), ets:info(T, name) =:= quic_unvalidated].

%% The first Initial of a real client, captured without sending it.
client_initial() ->
    Self = self(),
    Tag = make_ref(),
    Adapter = #{
        send_fun => fun(_IP, _Port, Pkt) ->
            Self ! {Tag, iolist_to_binary(Pkt)},
            ok
        end,
        close_fun => fun() -> ok end,
        local => {{127, 0, 0, 1}, 0},
        socket_ref => make_ref()
    },
    Opts = (client_opts())#{socket_backend => adapter, socket_adapter => Adapter},
    %% The adapter captures the Initial, so the port is never used.
    {ok, Conn} = quic:connect(<<"127.0.0.1">>, 4433, Opts, self()),
    Initial =
        receive
            {Tag, Datagram} -> Datagram
        after 5000 -> error(no_client_initial)
        end,
    quic:close(Conn, normal),
    Initial.
