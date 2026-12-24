%%% -*- erlang -*-
%%%
%%% A distribution controller keeps what the connection refused in its own
%%% send queues. The VM announces only new data, so the controller has to
%%% retry what waits there itself.

-module(quic_dist_send_queue_tests).

-include_lib("eunit/include/eunit.hrl").

%% The connection refuses a message once; nothing else is sent after it.
refused_message_is_sent_without_new_data_test() ->
    Conn = fake_conn(self(), 1),
    Ctrl = connected_controller(Conn),
    Msg = dist_message(),
    ok = quic_dist_controller:send(Ctrl, Msg),
    {refused, Sid} = next_send(),
    ?assertEqual({sent, Sid, <<(byte_size(Msg)):32, Msg/binary>>}, next_send()),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% While the connection keeps refusing, the retry goes on, in order.
refused_messages_keep_their_order_test() ->
    Conn = fake_conn(self(), 3),
    Ctrl = connected_controller(Conn),
    Msg = dist_message(),
    ok = quic_dist_controller:send(Ctrl, Msg),
    ok = quic_dist_controller:send(Ctrl, Msg),
    Framed = <<(byte_size(Msg)):32, Msg/binary>>,
    {refused, Sid} = next_send(),
    ?assertEqual(
        [{refused, Sid}, {refused, Sid}, {sent, Sid, Framed}, {sent, Sid, Framed}],
        [next_send() || _ <- lists:seq(1, 4)]
    ),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%%====================================================================
%% Helpers
%%====================================================================

%% A process-to-process SEND (tag 22) between two pids of the same pair,
%% so every copy is routed to the same data stream.
dist_message() ->
    From = <<88, 119, 6, "a@host", 1:32, 0:32, 1:32>>,
    To = <<88, 119, 6, "b@host", 2:32, 0:32, 1:32>>,
    <<112, 131, 104, 3, 97, 22, From/binary, To/binary>>.

connected_controller(Conn) ->
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, client),
    quic_dist_controller:set_node(Ctrl, 'b@host'),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    Ctrl ! {handshake_complete, 'b@host'},
    connected = wait_for_state(Ctrl, connected, 40),
    Ctrl.

%% Refuses the first Refusals writes with send_queue_full, and reports
%% every write to Watcher.
fake_conn(Watcher, Refusals) ->
    spawn(fun() -> fake_conn_loop(Watcher, Refusals, 0) end).

fake_conn_loop(Watcher, Refusals, NextStream) ->
    receive
        {'$gen_call', From, open_stream} ->
            gen_statem:reply(From, {ok, NextStream}),
            fake_conn_loop(Watcher, Refusals, NextStream + 4);
        {'$gen_call', From, {send_data, Sid, _Data, _Fin}} when Refusals > 0 ->
            Watcher ! {refused, Sid},
            gen_statem:reply(From, {error, send_queue_full}),
            fake_conn_loop(Watcher, Refusals - 1, NextStream);
        {'$gen_call', From, {send_data, Sid, Data, _Fin}} ->
            Watcher ! {sent, Sid, iolist_to_binary(Data)},
            gen_statem:reply(From, ok),
            fake_conn_loop(Watcher, Refusals, NextStream);
        {'$gen_call', From, _Other} ->
            gen_statem:reply(From, ok),
            fake_conn_loop(Watcher, Refusals, NextStream);
        stop ->
            ok;
        _ ->
            fake_conn_loop(Watcher, Refusals, NextStream)
    end.

next_send() ->
    receive
        {refused, _} = R -> R;
        {sent, _, _} = S -> S
    after 1000 -> none
    end.

wait_for_state(_Pid, Want, 0) ->
    {timeout, Want};
wait_for_state(Pid, Want, N) ->
    case sys:get_state(Pid) of
        {Want, _} ->
            Want;
        _ ->
            timer:sleep(25),
            wait_for_state(Pid, Want, N - 1)
    end.
