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
-define(REQUEST_REJECTED, 16#010b).
-define(MESSAGE_ERROR, 16#010e).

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
        Mon = watch(Handler),
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        ?assertEqual({shutdown, {stream_reset, 0, ?REQUEST_CANCELLED}}, down(Mon)),
        stop(Conn, Fake)
    end}.

stop_sending_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        Mon = watch(Handler),
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        ?assertEqual({shutdown, {stop_sending, 0, ?REQUEST_CANCELLED}}, down(Mon)),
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
        Mon = watch(Handler),
        Conn ! {quic, Fake, {stream_data, 0, <<>>, true}},
        ?assertMatch({shutdown, {stream_reset, 0, _}}, down(Mon)),
        stop(Conn, Fake)
    end}.

peer_close_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        Mon = watch(Handler),
        Conn ! {quic, Fake, {closed, {peer_closed, application, 0, <<>>}}},
        ?assertEqual({shutdown, connection_closed}, down(Mon)),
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

%% A connection that crashes stops the handlers it started, like one the
%% peer closes, and leaves a registered one running.
h3_crash_stops_the_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        Ref = watch(Handler),
        crash(Conn),
        receive
            {'DOWN', Ref, process, Handler, Reason} ->
                ?assertEqual({shutdown, connection_closed}, Reason)
        after 500 -> error(still_running)
        end,
        stop(Conn, Fake)
    end}.

%% A clean stop, as when a handler closes its own connection, leaves the
%% handler to finish.
clean_stop_leaves_the_handler_running_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/slow">>),
        ok = gen_statem:stop(Conn, normal, 1000),
        ?assert(is_process_alive(Handler)),
        exit(Handler, kill),
        exit(Fake, kill)
    end}.

h3_crash_keeps_registered_handler_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Handler = request(Conn, Fake, 0, <<"/register">>),
        receive
            {registered, Handler} -> ok
        after 500 -> error(not_registered)
        end,
        crash(Conn),
        ?assert(is_process_alive(Handler)),
        exit(Handler, kill),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Early data (RFC 8470 Section 3)
%%====================================================================

%% Technique 2: a request that arrives before the handshake completes,
%% in 0-RTT, is processed only once it has.
request_in_early_data_waits_for_the_handshake_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        Self = self(),
        Handler = fun(C, StreamId, _Method, Path, _Headers) -> handle(Self, C, StreamId, Path) end,
        Fake = spawn(fun fake_quic_loop/0),
        {ok, Conn} = gen_statem:start(
            quic_h3_connection, {server, Fake, #{handler => Handler}, Self}, []
        ),
        Conn ! {quic, Fake, {stream_data, 0, headers_frame(<<"/slow">>, []), false}},
        ?assertEqual(
            none,
            receive
                {handler, P} -> P
            after 100 -> none
            end
        ),
        ?assertEqual([], flush_requests()),
        Conn ! {quic, Fake, {connected, #{}}},
        _ = handler(),
        ?assertEqual([0], flush_requests()),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% GOAWAY (RFC 9114 Section 5.2)
%%====================================================================

goaway_without_requests_names_zero_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        ok = quic_h3_connection:goaway(Conn),
        ?assertEqual(0, goaway_sent(Conn)),
        stop(Conn, Fake)
    end}.

goaway_names_the_stream_after_the_last_request_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        _ = request(Conn, Fake, 0, <<"/slow">>),
        _ = request(Conn, Fake, 8, <<"/slow">>),
        ok = quic_h3_connection:goaway(Conn),
        ?assertEqual(12, goaway_sent(Conn)),
        stop(Conn, Fake)
    end}.

%% A request at or above the identifier is reset and read no further,
%% unseen by the owner and with no handler; one below it is still served.
request_at_or_above_goaway_is_rejected_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        _ = request(Conn, Fake, 0, <<"/slow">>),
        _ = request(Conn, Fake, 8, <<"/slow">>),
        ok = quic_h3_connection:goaway(Conn),
        12 = goaway_sent(Conn),
        flush_requests(),
        Conn ! {quic, Fake, {stream_data, 12, headers_frame(<<"/slow">>, []), false}},
        meck:wait(quic, reset_stream, ['_', 12, ?REQUEST_REJECTED], 1000),
        meck:wait(quic, stop_sending, ['_', 12, ?REQUEST_REJECTED], 1000),
        Conn ! {quic, Fake, {stream_data, 12, <<0, 1, $x>>, false}},
        _ = request(Conn, Fake, 4, <<"/slow">>),
        receive
            {quic_h3, Conn, {request, 4, _, _, _}} -> ok
        after 500 -> error(late_request_not_served)
        end,
        ?assertEqual([], flush_requests()),
        ?assertEqual(
            none,
            receive
                {handler, P} -> P
            after 100 -> none
            end
        ),
        stop(Conn, Fake)
    end}.

%% WebTransport draft-17 Section 4.7: new WebTransport streams are
%% allowed after GOAWAY, so a claimed stream is not rejected; a request
%% stream the claim fun leaves is.
wt_stream_after_goaway_is_claimed_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        Claim = fun
            (bidi, _StreamId, 16#41) -> claim;
            (_Dir, _StreamId, _Type) -> ignore
        end,
        {Fake, Conn} = start_server(#{stream_type_handler => Claim}),
        %% the session's CONNECT stream
        _ = request(Conn, Fake, 0, <<"/slow">>),
        ok = quic_h3_connection:goaway(Conn),
        4 = goaway_sent(Conn),
        Conn ! {quic, Fake, {stream_data, 8, <<16#40, 16#41, $x>>, false}},
        receive
            {quic_h3, Conn, {stream_type_open, bidi, 8, 16#41}} -> ok
        after 500 -> error(not_claimed)
        end,
        Conn ! {quic, Fake, {stream_data, 12, headers_frame(<<"/slow">>, []), false}},
        meck:wait(quic, reset_stream, ['_', 12, ?REQUEST_REJECTED], 1000),
        ?assertNot(meck:called(quic, reset_stream, ['_', 8, '_'])),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% CONNECT (RFC 9114 Section 4.4)
%%====================================================================

%% A plain CONNECT needs no setting from either side: the client's
%% SETTINGS here are empty.
plain_connect_reaches_the_owner_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Conn ! {quic, Fake, {stream_data, 0, connect_frame([]), false}},
        receive
            {quic_h3, Conn, {request, 0, <<"CONNECT">>, undefined, _}} -> ok
        after 500 -> error(no_request)
        end,
        ?assertNot(meck:called(quic, reset_stream, ['_', 0, '_'])),
        stop(Conn, Fake)
    end}.

connect_with_a_path_is_malformed_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        {Fake, Conn} = start_server(),
        Conn ! {quic, Fake, {stream_data, 0, connect_frame([{<<":path">>, <<"/">>}]), false}},
        meck:wait(quic, reset_stream, ['_', 0, ?MESSAGE_ERROR], 1000),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% HTTP/3 datagrams (RFC 9297 Section 2.1)
%%====================================================================

%% A datagram is delivered while the request's receive side is open, and
%% dropped once the request's FIN has arrived.
datagram_after_the_request_fin_is_dropped_test_() ->
    {setup, fun setup/0, fun teardown/1, fun() ->
        meck:expect(quic, get_peer_transport_params, fun(_) ->
            {ok, #{max_datagram_frame_size => 1200}}
        end),
        {Fake, Conn} = start_server(#{h3_datagram_enabled => true}, #{h3_datagram => 1}),
        _ = request(Conn, Fake, 0, <<"/slow">>),
        Conn ! {quic, Fake, {datagram, <<0, "open">>}},
        ?assertEqual({datagram, 0, <<"open">>}, datagram(Conn)),
        Conn ! {quic, Fake, {stream_data, 4, headers_frame(<<"/slow">>, []), true}},
        _ = handler(),
        Conn ! {quic, Fake, {datagram, <<1, "ended">>}},
        ?assertEqual(none, datagram(Conn)),
        stop(Conn, Fake)
    end}.

%%====================================================================
%% Helpers
%%====================================================================

datagram(Conn) ->
    receive
        {quic_h3, Conn, {datagram, _, _} = Datagram} -> Datagram
    after 200 -> none
    end.

connect_frame(Extra) ->
    Block = quic_qpack:encode(
        [{<<":method">>, <<"CONNECT">>}, {<<":authority">>, <<"example.com:443">>} | Extra]
    ),
    quic_h3_frame:encode({headers, Block}).

%% The connection fails on its next stream reset.
crash(Conn) ->
    meck:expect(quic, reset_stream, fun(_, _, _) -> error(boom) end),
    Ref = erlang:monitor(process, Conn),
    ok = quic_h3:cancel(Conn, 0),
    receive
        {'DOWN', Ref, process, Conn, _} -> ok
    after 500 -> error(no_crash)
    end.

goaway_sent(Conn) ->
    receive
        {quic_h3, Conn, {goaway_sent, Id}} -> Id
    after 500 -> error(no_goaway_sent)
    end.

%% The requests the owner was told of so far.
flush_requests() ->
    receive
        {quic_h3, _, {request, StreamId, _, _, _}} -> [StreamId | flush_requests()]
    after 0 -> []
    end.

start_server() ->
    start_server(#{}).

start_server(Opts) ->
    start_server(Opts, #{}).

start_server(Opts, PeerSettings) ->
    Self = self(),
    Handler = fun(C, StreamId, _Method, Path, _Headers) -> handle(Self, C, StreamId, Path) end,
    Fake = spawn(fun fake_quic_loop/0),
    {ok, Conn} = gen_statem:start(
        quic_h3_connection, {server, Fake, Opts#{handler => Handler}, Self}, []
    ),
    Conn ! {quic, Fake, {connected, #{}}},
    wait_state(Conn, h3_connecting, 500),
    Type = quic_h3_frame:encode_stream_type(control),
    Settings = quic_h3_frame:encode_settings(PeerSettings),
    Conn ! {quic, Fake, {stream_data, 2, <<Type/binary, Settings/binary>>, false}},
    wait_state(Conn, connected, 500),
    {Fake, Conn}.

handle(_Test, _Conn, _StreamId, undefined) ->
    %% a CONNECT
    ok;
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

%% A monitor only sends a request to the handler; the connection's exit
%% signal can reach it first and turn the result into noproc. Until
%% is_process_alive/1 answers, every signal this process sent the
%% handler has been delivered, so the monitor is in place before the
%% event that stops it.
watch(Handler) ->
    Mon = erlang:monitor(process, Handler),
    true = is_process_alive(Handler),
    Mon.

down(Mon) ->
    receive
        {'DOWN', Mon, process, _Pid, Reason} -> Reason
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
