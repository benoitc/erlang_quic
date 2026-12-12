%%% -*- erlang -*-
%%%
%%% The process a server request is dispatched to lives no longer than
%%% the request: a peer reset, a STOP_SENDING, a stream error or the peer
%%% closing the connection stops it, unless it, or a process it handed
%%% the stream to, registered for the stream with set_stream_handler/3 and
%%% so hears about it (RFC 9114 Section 4.1.1).

-module(quic_h3_request_handler_tests).

-include_lib("eunit/include/eunit.hrl").

-define(REQUEST_CANCELLED, 16#010c).

setup() ->
    meck:new(quic, [passthrough]),
    meck:expect(quic, set_owner_sync, fun(_, _) -> ok end),
    meck:expect(quic, close, fun(_) -> ok end),
    meck:expect(quic, close, fun(_, _, _) -> ok end),
    meck:expect(quic, safe_close, fun(_) -> ok end),
    meck:expect(quic, safe_close, fun(_, _, _) -> ok end),
    meck:expect(quic, datagram_max_size, fun(_) -> 0 end),
    Uni = counters:new(1, []),
    meck:expect(quic, open_unidirectional_stream, fun(_) ->
        counters:add(Uni, 1, 1),
        {ok, (counters:get(Uni, 1) - 1) * 4 + 3}
    end),
    meck:expect(quic, send_data, fun(_, _, _, _) -> ok end),
    meck:expect(quic, set_stream_priority, fun(_, _, _, _) -> ok end),
    meck:expect(quic, reset_stream, fun(_, _, _) -> ok end),
    meck:expect(quic, stop_sending, fun(_, _, _) -> ok end),
    ok.

teardown(_) ->
    meck:unload(quic).

peer_reset_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        ?assertEqual({shutdown, {stream_reset, 0, ?REQUEST_CANCELLED}}, down(Handler)),
        stop(Conn, Fake)
    end}.

stop_sending_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        ?assertEqual({shutdown, {stop_sending, 0, ?REQUEST_CANCELLED}}, down(Handler)),
        stop(Conn, Fake)
    end}.

stream_error_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Conn !
            {quic, Fake,
                {stream_data, 0, headers_frame(<<"/slow">>, [{<<"content-length">>, <<"5">>}]),
                    false}},
        Handler = handler(),
        Conn ! {quic, Fake, {stream_data, 0, <<>>, true}},
        ?assertMatch({shutdown, {stream_reset, 0, _}}, down(Handler)),
        stop(Conn, Fake)
    end}.

peer_close_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        Conn ! {quic, Fake, {closed, {peer_closed, application, 0, <<>>}}},
        ?assertEqual({shutdown, connection_closed}, down(Handler)),
        stop(Conn, Fake)
    end}.

registered_handler_is_told_and_keeps_running_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/register">>),
        receive
            {registered, Handler} -> ok
        after 500 -> error(not_registered)
        end,
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        receive
            {told, Handler, {stream_reset, 0, ?REQUEST_CANCELLED}} -> ok
        after 500 -> error(not_told)
        end,
        ?assert(is_process_alive(Handler)),
        exit(Handler, kill),
        stop(Conn, Fake)
    end}.

%% A handler that hands the stream to another process, as a WebSocket or
%% WebTransport upgrade does, is not stopped: the new handler is told.
handler_that_hands_the_stream_over_keeps_running_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/hand_over">>),
        Session =
            receive
                {handed_over, Handler, S} -> S
            after 500 -> error(not_handed_over)
            end,
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        receive
            {told, Session, {stream_reset, 0, ?REQUEST_CANCELLED}} -> ok
        after 500 -> error(not_told)
        end,
        ?assert(is_process_alive(Handler)),
        exit(Handler, kill),
        exit(Session, kill),
        stop(Conn, Fake)
    end}.

handler_that_cancels_keeps_running_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/cancel">>),
        receive
            {cancelled, Handler} -> ok
        after 500 -> error(not_cancelled)
        end,
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        _ = sys:get_state(Conn),
        ?assert(is_process_alive(Handler)),
        exit(Handler, kill),
        stop(Conn, Fake)
    end}.

finished_request_keeps_its_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Conn ! {quic, Fake, {stream_data, 0, headers_frame(<<"/answer">>, []), true}},
        Handler = handler(),
        receive
            {answered, Handler} -> ok
        after 500 -> error(not_answered)
        end,
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        _ = sys:get_state(Conn),
        ?assert(is_process_alive(Handler)),
        exit(Handler, kill),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Helpers
%%====================================================================

start_server() ->
    Self = self(),
    Handler = fun(C, StreamId, _Method, Path, _Headers) -> handle(Self, C, StreamId, Path) end,
    Fake = spawn(fun fake_quic_loop/0),
    {ok, Conn} = gen_statem:start(
        quic_h3_connection, {server, Fake, #{handler => Handler}, Self}, []
    ),
    Conn ! {quic, Fake, {connected, #{}}},
    wait_state(Conn, h3_connecting, 500),
    Type = quic_h3_frame:encode_stream_type(control),
    Settings = quic_h3_frame:encode_settings(#{}),
    Conn ! {quic, Fake, {stream_data, 2, <<Type/binary, Settings/binary>>, false}},
    wait_state(Conn, connected, 500),
    {Fake, Conn}.

handle(Test, _Conn, _StreamId, <<"/slow">>) ->
    Test ! {handler, self()},
    receive
    after infinity -> ok
    end;
handle(Test, Conn, StreamId, <<"/register">>) ->
    Test ! {handler, self()},
    ok = quic_h3:set_stream_handler(Conn, StreamId, self()),
    Test ! {registered, self()},
    receive
        {quic_h3, Conn, {stream_reset, _, _} = Reset} -> Test ! {told, self(), Reset}
    end,
    receive
    after infinity -> ok
    end;
handle(Test, Conn, StreamId, <<"/hand_over">>) ->
    Test ! {handler, self()},
    Session = spawn(fun() ->
        receive
            {quic_h3, Conn, {stream_reset, _, _} = Reset} -> Test ! {told, self(), Reset}
        end
    end),
    ok = quic_h3:set_stream_handler(Conn, StreamId, Session),
    Test ! {handed_over, self(), Session},
    receive
    after infinity -> ok
    end;
handle(Test, Conn, StreamId, <<"/answer">>) ->
    Test ! {handler, self()},
    ok = quic_h3:send_response(Conn, StreamId, 200, []),
    ok = quic_h3:send_data(Conn, StreamId, <<"ok">>, true),
    Test ! {answered, self()},
    receive
    after infinity -> ok
    end;
handle(Test, Conn, StreamId, <<"/cancel">>) ->
    Test ! {handler, self()},
    ok = quic_h3:cancel(Conn, StreamId),
    _ = sys:get_state(Conn),
    Test ! {cancelled, self()},
    receive
    after infinity -> ok
    end.

request(Conn, Fake, StreamId, Path) ->
    Conn ! {quic, Fake, {stream_data, StreamId, headers_frame(Path, []), false}},
    handler().

handler() ->
    receive
        {handler, Pid} -> Pid
    after 500 -> error(handler_not_run)
    end.

headers_frame(Path, Extra) ->
    Block = quic_qpack:encode([
        {<<":method">>, <<"POST">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"example.com">>},
        {<<":path">>, Path}
        | Extra
    ]),
    quic_h3_frame:encode({headers, Block}).

down(Pid) ->
    Ref = erlang:monitor(process, Pid),
    receive
        {'DOWN', Ref, process, Pid, Reason} -> Reason
    after 500 -> still_running
    end.

wait_state(_Pid, Target, Timeout) when Timeout =< 0 ->
    error({timeout_waiting_for_state, Target});
wait_state(Pid, Target, Timeout) ->
    case sys:get_state(Pid, 1000) of
        {Target, _} ->
            ok;
        _ ->
            timer:sleep(10),
            wait_state(Pid, Target, Timeout - 10)
    end.

stop(Conn, Fake) ->
    exit(Conn, kill),
    exit(Fake, kill),
    ok.

fake_quic_loop() ->
    receive
        stop -> ok;
        _ -> fake_quic_loop()
    end.
