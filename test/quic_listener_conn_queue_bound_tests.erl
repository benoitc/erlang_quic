%% The listener bounds what it queues at a connection that is not
%% keeping up, for datagrams that arrive singly as well as for trains.
-module(quic_listener_conn_queue_bound_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(SOURCES, 10).

single_datagrams_are_bounded_test_() ->
    {timeout, 30, fun single_datagrams_are_bounded/0}.

single_datagrams_are_bounded() ->
    Opts = #{cert => <<"cert">>, key => crypto:strong_rand_bytes(32), alpn => [<<"h3">>]},
    {ok, Listener} = quic_listener:start(0, Opts),
    Port = quic_listener:get_port(Listener),
    Socks = [element(2, {ok, _} = gen_udp:open(0, [binary])) || _ <- lists:seq(1, ?SOURCES)],
    Conn = stalled_connection(2 * queue_max() + 1),
    try
        CID = crypto:strong_rand_bytes(8),
        ok = quic_listener:register_cid(Listener, CID, Conn),
        %% A call, so the registration is handled before the datagrams.
        _ = quic_listener:get_port(Listener),
        Drops = quic_listener:recv_drops(),
        [
            ok = gen_udp:send(S, {127, 0, 0, 1}, Port, <<16#40, CID/binary, 0:(40 * 8)>>)
         || S <- Socks
        ],
        ok = wait_until(fun() -> quic_listener:recv_drops() >= Drops + ?SOURCES end),
        ?assertEqual(
            {message_queue_len, 2 * queue_max() + 1}, process_info(Conn, message_queue_len)
        )
    after
        lists:foreach(fun gen_udp:close/1, Socks),
        exit(Conn, kill),
        quic_listener:stop(Listener)
    end.

train_over_bound_keeps_one_packet_test() ->
    Conn = stalled_connection(queue_max() + 1),
    ok = quic_listener:send_packets_to_connection(Conn, [<<"a">>, <<"b">>], addr, queue_max()),
    ?assertEqual({message_queue_len, queue_max() + 2}, process_info(Conn, message_queue_len)),
    exit(Conn, kill).

train_far_over_bound_is_dropped_test() ->
    Conn = stalled_connection(2 * queue_max() + 1),
    _ = quic_listener:send_packets_to_connection(Conn, [<<"a">>, <<"b">>], addr, queue_max()),
    ?assertEqual({message_queue_len, 2 * queue_max() + 1}, process_info(Conn, message_queue_len)),
    exit(Conn, kill).

queue_max() ->
    quic_socket:recv_queue_max(?DEFAULT_INITIAL_MAX_DATA).

stalled_connection(Prefill) ->
    Pid = spawn(fun() ->
        receive
            never -> ok
        end
    end),
    [Pid ! {prefill, I} || I <- lists:seq(1, Prefill)],
    Pid.

wait_until(Fun) ->
    wait_until(Fun, 200).

wait_until(_Fun, 0) ->
    timeout;
wait_until(Fun, N) ->
    case Fun() of
        true ->
            ok;
        false ->
            timer:sleep(10),
            wait_until(Fun, N - 1)
    end.
