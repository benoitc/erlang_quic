%%% -*- erlang -*-
%%%
%%% Connections whose client address is not yet validated (RFC 9000
%%% Section 8.1) are bounded: past the bound a client without a token
%%% gets a Retry, and such connections do not hold `max_connections'
%%% slots against clients with a validated address.

-module(quic_listener_unvalidated_tests).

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
