%% A socket-backend listener that is behind keeps routing datagrams for
%% its connections and sheds the ones that would start new connections.
-module(quic_listener_socket_backpressure_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(SOFT_MAX, 1024).
-define(HARD_MAX, 4096).

backlogged_listener_sheds_new_initials_test_() ->
    on_linux({timeout, 30, fun backlogged_listener_sheds_new_initials/0}).

backlogged_listener_sheds_new_initials() ->
    with_listener(fun(Listener, Sock, CID, Conn) ->
        Prefill = ?SOFT_MAX + 100,
        true = erlang:suspend_process(Listener),
        [Listener ! {prefill, I} || I <- lists:seq(1, Prefill)],
        [send(Sock, unreadable_initial(crypto:strong_rand_bytes(8))) || _ <- lists:seq(1, 20)],
        Short = short_packet(CID),
        send(Sock, Short),
        ok = wait_until(fun() -> lists:member(Short, forwarded(Listener)) end),
        ?assertEqual([Short], forwarded(Listener)),
        ?assertEqual({message_queue_len, Prefill + 1}, process_info(Listener, message_queue_len)),
        true = erlang:resume_process(Listener),
        receive
            {Conn, {quic_packet, Short, _}} -> ok
        after 5000 -> error(not_routed)
        end
    end).

listener_far_behind_drops_everything_test_() ->
    on_linux({timeout, 30, fun listener_far_behind_drops_everything/0}).

listener_far_behind_drops_everything() ->
    with_listener(fun(Listener, Sock, CID, _Conn) ->
        Prefill = ?HARD_MAX + 100,
        Drops = quic_listener:recv_drops(),
        true = erlang:suspend_process(Listener),
        [Listener ! {prefill, I} || I <- lists:seq(1, Prefill)],
        send(Sock, short_packet(CID)),
        ok = wait_until(fun() -> quic_listener:recv_drops() > Drops end),
        ?assertEqual({message_queue_len, Prefill}, process_info(Listener, message_queue_len)),
        true = erlang:resume_process(Listener)
    end).

%% quic_socket picks the OTP socket backend, and with it the receiver
%% process under test, on Linux only.
on_linux(Test) ->
    case os:type() of
        {unix, linux} -> [Test];
        _ -> []
    end.

with_listener(Fun) ->
    Opts = #{
        socket_backend => socket,
        cert => <<"cert">>,
        key => crypto:strong_rand_bytes(32),
        alpn => [<<"h3">>]
    },
    {ok, Listener} = quic_listener:start(0, Opts),
    %% Connected to the listener, so send/2 needs no port.
    {ok, Sock} = gen_udp:open(0, [binary]),
    ok = gen_udp:connect(Sock, {127, 0, 0, 1}, quic_listener:get_port(Listener)),
    Self = self(),
    Conn = spawn(fun() -> relay(Self) end),
    CID = crypto:strong_rand_bytes(8),
    ok = quic_listener:register_cid(Listener, CID, Conn),
    %% A call, so the registration is handled before the test suspends it.
    _ = quic_listener:get_port(Listener),
    try
        Fun(Listener, Sock, CID, Conn)
    after
        catch erlang:resume_process(Listener),
        gen_udp:close(Sock),
        exit(Conn, kill),
        quic_listener:stop(Listener)
    end.

relay(Pid) ->
    receive
        Msg ->
            Pid ! {self(), Msg},
            relay(Pid)
    end.

send(Sock, Packet) ->
    ok = gen_udp:send(Sock, Packet).

forwarded(Listener) ->
    {messages, Msgs} = process_info(Listener, messages),
    lists:append([Packets || {gro_packets, _, _, _, Packets} <- Msgs]).

short_packet(CID) ->
    <<16#40, CID/binary, 0:(40 * 8)>>.

unreadable_initial(DCID) ->
    Hdr = <<16#C0, ?QUIC_VERSION_1:32, 8, DCID/binary, 8, "src-cid0", 1:2, 16383:14>>,
    <<Hdr/binary, 0:((1200 - byte_size(Hdr)) * 8)>>.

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
