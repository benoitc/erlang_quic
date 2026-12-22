%%% -*- erlang -*-
%%%
%%% The dist controller lives exactly as long as the dist_util process
%%% it serves, and a connection that goes away fails the read that is
%%% waiting on it.
%%%
%%% `dist_util' assumes the socket closes when the handshake process
%%% terminates (dist_util.erl, "The termination of this process does
%%% also imply that the Socket is closed"). net_kernel relies on it to
%%% resolve a simultaneous connect: it kills the losing setup with
%%% `remarked', and the peer is supposed to notice the drop. Here the
%%% controller owns the connection, not the handshake process, so
%%% without these two rules the peer blocks in `recv_status' until
%%% dist_util's setup timer fires seconds later, and net_kernel keeps a
%%% pending entry for that node the whole time.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_dist_controller_lifetime_tests).

-include_lib("eunit/include/eunit.hrl").

%%====================================================================
%% Tests
%%====================================================================

%% net_kernel kills the losing setup process outright. The connection it
%% was handshaking over must not survive it.
handshake_owner_death_closes_the_connection_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Owner = blocked_reader(Ctrl),
    MRef = erlang:monitor(process, Ctrl),
    exit(Owner, remarked),
    ?assertMatch({ok, _}, wait_down(MRef, 2000)),
    ?assert(closed(Conn)),
    stop_conn(Conn).

%% Only the handshake process counts. Another process going down is
%% nothing to the controller.
only_the_handshake_owner_counts_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    _Owner = blocked_reader(Ctrl),
    Unrelated = spawn(fun() ->
        receive
            stop -> ok
        end
    end),
    MRef = erlang:monitor(process, Ctrl),
    exit(Unrelated, kill),
    ?assertEqual(timeout, wait_down(MRef, 300)),
    ?assertNot(closed(Conn)),
    gen_statem:stop(Ctrl),
    stop_conn(Conn).

%% A read waiting on a connection that dies answers `{error, closed}',
%% which dist_util turns into a clean shutdown. Left unanswered it is the
%% caller that dies, out of a gen_statem call.
a_closed_connection_fails_the_pending_read_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Reader = reader(Ctrl),
    ok = wait_blocked(Reader, 2000),
    Ctrl ! {quic, Conn, {closed, normal}},
    ?assertEqual({ok, {error, closed}}, wait_read(Reader, 2000)),
    stop_conn(Conn).

a_transport_error_fails_the_pending_read_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Reader = reader(Ctrl),
    ok = wait_blocked(Reader, 2000),
    Ctrl ! {quic, Conn, {transport_error, 16#0a, protocol_violation}},
    ?assertEqual({ok, {error, closed}}, wait_read(Reader, 2000)),
    stop_conn(Conn).

%% With an auth callback the controller waits in `init_state' for the
%% QUIC handshake, and a close finds it there.
a_close_before_the_auth_callback_is_a_shutdown_test() ->
    Conn = fake_conn(),
    Auth = {fun(_Info) -> ok end, 5000},
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, server, Auth),
    _ = erlang:unlink(Ctrl),
    MRef = erlang:monitor(process, Ctrl),
    Ctrl ! {quic, Conn, {closed, {peer_closed, application, 7, <<>>}}},
    ?assertMatch({ok, {shutdown, _}}, wait_down(MRef, 2000)),
    stop_conn(Conn).

%% Before the handshake completes the peer has not passed the cookie
%% check. However it ends the connection, the controller stops without a
%% crash report.
a_close_before_the_handshake_completes_is_a_shutdown_test_() ->
    [
        ?_assertMatch({ok, {shutdown, _}}, stop_reason_after(Event))
     || Event <- [
            {closed, {peer_closed, application, 7, <<>>}},
            {closed, {peer_closed, transport, 16#0a, 0, <<"no">>}},
            {closed, stateless_reset},
            {transport_error, 16#0a, protocol_violation}
        ]
    ].

%% The dialing side opens its streams as it starts. A peer that closed
%% right after the QUIC handshake makes that fail.
a_dial_to_a_closed_connection_is_a_shutdown_test() ->
    Conn = spawn(fun draining_conn_loop/0),
    Trap = process_flag(trap_exit, true),
    try
        {ok, Ctrl} = quic_dist_controller:start_link(Conn, client),
        Reason =
            receive
                {'EXIT', Ctrl, R} -> R
            after 2000 -> timeout
            end,
        ?assertMatch({shutdown, {stream_setup_failed, _}}, Reason)
    after
        process_flag(trap_exit, Trap),
        Conn ! stop
    end.

%% Once the handshake has completed a close with an error code is
%% reported as before.
a_close_with_an_error_code_when_connected_is_reported_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Ctrl ! {handshake_complete, 'b@host'},
    ok = wait_state(Ctrl, connected, 2000),
    MRef = erlang:monitor(process, Ctrl),
    Reason = {peer_closed, application, 7, <<>>},
    Ctrl ! {quic, Conn, {closed, Reason}},
    ?assertEqual({ok, {connection_closed, Reason}}, wait_down(MRef, 2000)),
    stop_conn(Conn).

%% What the peer sent before the cookie check is not printed with the
%% controller state, only how much of it there is.
status_shows_buffer_sizes_not_contents_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Sent = crypto:strong_rand_bytes(32),
    Ctrl ! {quic, Conn, {stream_data, 0, <<"ctl:", Sent/binary>>, false}},
    Ctrl ! {quic, Conn, {stream_data, 4, <<"data:", Sent/binary>>, false}},
    {status, _, _, Items} = sys:get_status(Ctrl),
    ?assertEqual(nomatch, binary:match(term_to_binary(Items), Sent)),
    Text = lists:flatten(io_lib:format("~w", [Items])),
    ?assertNotEqual(nomatch, string:find(Text, "{bytes,36}")),
    ?assertNotEqual(nomatch, string:find(Text, "{bytes,37}")),
    gen_statem:stop(Ctrl),
    stop_conn(Conn).

%% A buffer of a shape format_status/1 does not expect is hidden, not
%% printed.
status_hides_a_buffer_of_an_unexpected_shape_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Sent = crypto:strong_rand_bytes(32),
    Ctrl ! {quic, Conn, {stream_data, 4, Sent, false}},
    {handshaking, Data} = sys:get_state(Ctrl),
    Buffers = #{4 => Sent},
    [Pos] = [I || I <- lists:seq(1, tuple_size(Data)), element(I, Data) =:= Buffers],
    Odd = setelement(Pos, Data, #{4 => [Sent]}),
    Status = quic_dist_controller:format_status(#{
        state => handshaking,
        data => Odd,
        reason => normal,
        queue => [],
        postponed => [],
        timeouts => [],
        log => []
    }),
    ?assertEqual(nomatch, binary:match(term_to_binary(Status), Sent)),
    gen_statem:stop(Ctrl),
    stop_conn(Conn).

%% The listener made the server controller the owner before the first
%% packet. A peer that closes right away leaves a connection that refuses
%% any further swap; the controller must start all the same.
a_server_controller_starts_on_a_closed_connection_test() ->
    Conn = spawn(fun closed_conn_loop/0),
    Trap = process_flag(trap_exit, true),
    try
        {ok, Ctrl} = quic_dist_controller:start_link(Conn, server, undefined),
        ?assertEqual(ok, wait_state(Ctrl, handshaking, 2000)),
        ?assertEqual([], [E || {'EXIT', Pid, _} = E <- flush(), Pid =:= Ctrl]),
        unlink(Ctrl),
        exit(Ctrl, kill)
    after
        process_flag(trap_exit, Trap),
        Conn ! stop
    end.

%%====================================================================
%% Helpers
%%====================================================================

stop_reason_after(Event) ->
    {Conn, Ctrl} = handshaking_controller(),
    MRef = erlang:monitor(process, Ctrl),
    Ctrl ! {quic, Conn, Event},
    Result = wait_down(MRef, 2000),
    stop_conn(Conn),
    Result.

flush() ->
    receive
        Msg -> [Msg | flush()]
    after 0 -> []
    end.

%% A connection the peer closed after it took its owner.
draining_conn_loop() ->
    receive
        {'$gen_call', From, open_stream} ->
            gen_statem:reply(From, {error, {invalid_state, draining}}),
            draining_conn_loop();
        {'$gen_call', From, _Other} ->
            gen_statem:reply(From, ok),
            draining_conn_loop();
        stop ->
            ok;
        _ ->
            draining_conn_loop()
    end.

%% A connection the peer has closed: it refuses a new owner.
closed_conn_loop() ->
    receive
        {'$gen_call', From, {set_owner, _}} ->
            gen_statem:reply(From, {error, closed}),
            closed_conn_loop();
        {'$gen_call', From, _Other} ->
            gen_statem:reply(From, ok),
            closed_conn_loop();
        stop ->
            ok;
        _ ->
            closed_conn_loop()
    end.

%% A controller in `handshaking', the state the dist handshake runs in,
%% over a connection stub that answers the calls a controller makes and
%% records whether it was closed.
handshaking_controller() ->
    Conn = fake_conn(),
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, server, undefined),
    ok = wait_state(Ctrl, handshaking, 2000),
    %% Hand the controller back to a process that is not the test, so
    %% the test's own exit signals stay out of it.
    _ = erlang:unlink(Ctrl),
    {Conn, Ctrl}.

%% Stands in for the dist_util process: takes ownership, then blocks in
%% the read that `recv_status' blocks in.
blocked_reader(Ctrl) ->
    Parent = self(),
    Pid = spawn(fun() ->
        ok = quic_dist_controller:set_handshake_owner(Ctrl, self()),
        Parent ! {owner_ready, self()},
        catch quic_dist_controller:recv(Ctrl, 0, infinity)
    end),
    receive
        {owner_ready, Pid} -> ok
    after 2000 -> error(owner_never_started)
    end,
    ok = wait_blocked(Pid, 2000),
    Pid.

%% Reports what the read returned rather than dying with it.
reader(Ctrl) ->
    Parent = self(),
    spawn(fun() ->
        Result =
            try
                quic_dist_controller:recv(Ctrl, 0, infinity)
            catch
                Class:Reason -> {caught, Class, Reason}
            end,
        Parent ! {read_result, self(), Result}
    end).

%% The read has to be in flight before the connection goes away,
%% otherwise the test proves nothing about a pending one.
wait_blocked(_Pid, Left) when Left =< 0 ->
    {error, timeout};
wait_blocked(Pid, Left) ->
    case process_info(Pid, status) of
        {status, waiting} ->
            ok;
        _ ->
            timer:sleep(10),
            wait_blocked(Pid, Left - 10)
    end.

wait_read(Pid, Timeout) ->
    receive
        {read_result, Pid, Result} -> {ok, Result}
    after Timeout -> timeout
    end.

wait_down(MRef, Timeout) ->
    receive
        {'DOWN', MRef, process, _, Reason} -> {ok, Reason}
    after Timeout -> timeout
    end.

wait_state(_Ctrl, _State, Left) when Left =< 0 ->
    {error, timeout};
wait_state(Ctrl, State, Left) ->
    case element(1, sys:get_state(Ctrl)) of
        State ->
            ok;
        _ ->
            timer:sleep(10),
            wait_state(Ctrl, State, Left - 10)
    end.

%%--------------------------------------------------------------------
%% Connection stub
%%--------------------------------------------------------------------

%% Answers the gen_statem calls a controller makes at startup and
%% records the close so a test can assert the connection went with it.
fake_conn() ->
    spawn(fun() -> conn_loop(0, false) end).

conn_loop(NextStream, Closed) ->
    receive
        {'$gen_call', From, open_stream} ->
            gen_statem:reply(From, {ok, NextStream}),
            conn_loop(NextStream + 4, Closed);
        {'$gen_cast', {close, _}} ->
            conn_loop(NextStream, true);
        {'$gen_call', From, _Other} ->
            gen_statem:reply(From, ok),
            conn_loop(NextStream, Closed);
        {closed_p, Caller} ->
            Caller ! {closed_p, self(), Closed},
            conn_loop(NextStream, Closed);
        stop ->
            ok;
        _ ->
            conn_loop(NextStream, Closed)
    end.

closed(Conn) ->
    Conn ! {closed_p, self()},
    receive
        {closed_p, Conn, Value} -> Value
    after 2000 -> error(conn_stub_unresponsive)
    end.

stop_conn(Conn) ->
    Conn ! stop,
    ok.
