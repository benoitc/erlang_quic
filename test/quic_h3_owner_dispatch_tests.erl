%%% -*- erlang -*-
%%%
%%% One process serves every request of an HTTP/3 connection: with
%%% `handler => none' no process is started per request and the owner is
%%% given the bodies, in order with the requests, and returns their credit.
%%% `request_end_stream => true' tells it which requests have none.
%%%
%%% The first half drives the connection process over a fake QUIC one that
%%% passes on the credit it is asked for, the second half real connections.

-module(quic_h3_owner_dispatch_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic_h3.hrl").

-define(REQUEST_CANCELLED, 16#010c).
-define(KIB, 1024).
-define(WINDOW, (64 * ?KIB)).
-define(UPLOAD, (1024 * ?KIB)).
-define(PIECE, (16 * ?KIB)).
-define(WAIT_MS, 10000).
-define(OWNER_OPTS, #{handler => none}).

%%====================================================================
%% Events and credit, over a fake QUIC connection
%%====================================================================

setup() ->
    meck:new(quic, [passthrough]),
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

fake_quic_test_() ->
    {foreach, fun setup/0, fun teardown/1, [
        {atom_to_list(Name), Case}
     || {Name, Case} <- [
            {events_come_in_order, fun events_come_in_order/0},
            {no_process_per_request, fun no_process_per_request/0},
            {a_function_still_runs, fun a_function_still_runs/0},
            {bodies_wait_for_a_function, fun bodies_wait_for_a_function/0},
            {end_stream_is_told_once, fun end_stream_is_told_once/0},
            {end_stream_off_by_default, fun end_stream_off_by_default/0},
            {end_stream_keeps_a_handlers_fin, fun end_stream_keeps_a_handlers_fin/0},
            {end_stream_of_a_deferred_request, fun end_stream_of_a_deferred_request/0},
            {a_get_changes_no_flow_control, fun a_get_changes_no_flow_control/0},
            {a_body_is_credited_as_consumed, fun a_body_is_credited_as_consumed/0},
            {a_complete_body_is_owed_too, fun a_complete_body_is_owed_too/0},
            {bodies_are_not_buffered, fun bodies_are_not_buffered/0},
            {empty_pieces_are_not_sent, fun empty_pieces_are_not_sent/0},
            {an_answer_before_settings_is_not_lost, fun an_answer_before_settings_is_not_lost/0},
            {deferred_events_keep_their_order, fun deferred_events_keep_their_order/0},
            {resets_reach_the_owner, fun resets_reach_the_owner/0},
            {a_stopped_request_is_read_on, fun a_stopped_request_is_read_on/0},
            {the_owner_takes_a_stream_back, fun the_owner_takes_a_stream_back/0},
            {a_handler_passing_through_grants_nothing,
                fun a_handler_passing_through_grants_nothing/0},
            {what_a_handler_held_is_released_when_it_leaves,
                fun what_a_handler_held_is_released_when_it_leaves/0},
            {each_consumes_its_own_first, fun each_consumes_its_own_first/0},
            {a_new_handler_takes_over_what_is_owed, fun a_new_handler_takes_over_what_is_owed/0},
            {owed_bytes_outlive_a_handler_on_auto, fun owed_bytes_outlive_a_handler_on_auto/0},
            {an_auto_handler_replaced_by_a_manual_one,
                fun an_auto_handler_replaced_by_a_manual_one/0},
            {answering_leaves_no_monitor, fun answering_leaves_no_monitor/0},
            {the_peer_closing_is_told, fun the_peer_closing_is_told/0}
        ]
    ]}.

%% Two interleaved uploads, one with trailers.
events_come_in_order() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    data(Conn, Fake, 4, [headers_frame(<<"/b">>), data_frame(<<"b1">>)], false),
    data(Conn, Fake, 0, data_frame(<<"a1">>), false),
    data(Conn, Fake, 4, trailers_frame(), true),
    data(Conn, Fake, 0, data_frame(<<"a2">>), true),
    ?assertMatch(
        [
            {request, 0, <<"POST">>, <<"/a">>, _},
            {request, 4, <<"POST">>, <<"/b">>, _},
            {data, 4, <<"b1">>, false},
            {data, 0, <<"a1">>, false},
            {trailers, 4, [{<<"x-sum">>, <<"1">>}]},
            {data, 4, <<>>, true},
            {data, 0, <<"a2">>, true}
        ],
        events(Conn)
    ),
    stop(Conn, Fake).

no_process_per_request() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    1 = erlang:trace(Conn, true, [procs]),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), true),
    ?assertMatch([{request, 0, _, _, _}, {data, 0, <<>>, true}], events(Conn)),
    receive
        {trace, Conn, spawn, _, _} -> error(process_started)
    after 0 -> ok
    end,
    ?assertNot(meck:called(quic, send_data, [Fake, 0, '_', '_'])),
    stop(Conn, Fake).

a_function_still_runs() ->
    Test = self(),
    Handler = fun(_, Id, _, _, _) -> Test ! {handler, Id} end,
    {Fake, Conn} = start(#{handler => Handler}),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), true),
    receive
        {handler, 0} -> ok
    after 500 -> error(handler_not_run)
    end,
    ?assertMatch([{request, 0, _, _, _}], events(Conn)),
    stop(Conn, Fake).

%% Beside a request function a body waits for whoever registers.
bodies_wait_for_a_function() ->
    {Fake, Conn} = start(#{handler => fun(_, _, _, _, _) -> ok end}),
    data(Conn, Fake, 0, [headers_frame(<<"/a">>), data_frame(<<"a1">>)], false),
    ?assertMatch([{request, 0, _, _, _}], events(Conn)),
    ?assertEqual({ok, [{<<"a1">>, false}]}, quic_h3:set_stream_handler(Conn, 0, self())),
    data(Conn, Fake, 0, data_frame(<<"a2">>), true),
    ?assertEqual([{data, 0, <<"a2">>, true}], events(Conn)),
    stop(Conn, Fake).

end_stream_is_told_once() ->
    {Fake, Conn} = start(?OWNER_OPTS#{request_end_stream => true}),
    data(Conn, Fake, 0, headers_frame(<<"/get">>), true),
    ?assertMatch([{request, 0, _, <<"/get">>, _, true}], events(Conn)),
    data(Conn, Fake, 4, [headers_frame(<<"/post">>), data_frame(<<"x">>)], true),
    ?assertMatch([{request, 4, _, <<"/post">>, _, false}, {data, 4, <<"x">>, true}], events(Conn)),
    %% The end comes later, on its own.
    data(Conn, Fake, 8, headers_frame(<<"/late">>), false),
    data(Conn, Fake, 8, <<>>, true),
    ?assertMatch([{request, 8, _, <<"/late">>, _, false}, {data, 8, <<>>, true}], events(Conn)),
    %% The request is over on this side too: an answer finishes the stream.
    ok = quic_h3:respond(Conn, 0, 200, [], <<"ok">>),
    ?assertNot(is_map_key(0, streams(Conn))),
    stop(Conn, Fake).

end_stream_off_by_default() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/get">>), true),
    ?assertMatch([{request, 0, _, _, _}, {data, 0, <<>>, true}], events(Conn)),
    stop(Conn, Fake).

%% A handler is not told by the request event, so it still gets the end.
end_stream_keeps_a_handlers_fin() ->
    Test = self(),
    Handler = fun(C, Id, _, _, _) ->
        Test ! {handler, quic_h3:set_stream_handler(C, Id, self())}
    end,
    {Fake, Conn} = start(#{handler => Handler, request_end_stream => true}),
    data(Conn, Fake, 0, headers_frame(<<"/get">>), true),
    receive
        {handler, Got} -> ?assertEqual({ok, [{<<>>, true}]}, Got)
    after 500 -> error(handler_not_run)
    end,
    ?assertMatch([{request, 0, _, _, _, true}], events(Conn)),
    stop(Conn, Fake).

end_stream_of_a_deferred_request() ->
    Opts = #{
        handler => fun(_, _, _, _, _) -> ok end,
        request_end_stream => true,
        defer_requests_until_settings => true
    },
    {Fake, Conn} = start_without_settings(Opts),
    data(Conn, Fake, 0, headers_frame(<<"/get">>), true),
    data(Conn, Fake, 4, [headers_frame(<<"/post">>), data_frame(<<"x">>)], true),
    ?assertEqual([], events(Conn)),
    settings(Conn, Fake),
    ?assertMatch(
        [{request, 0, _, _, _, true}, {request, 4, _, _, _, false}],
        [E || E <- events(Conn), element(1, E) =:= request]
    ),
    stop(Conn, Fake).

a_get_changes_no_flow_control() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/get">>), true),
    _ = events(Conn),
    ?assertEqual([], credit(Fake)),
    stop(Conn, Fake).

%% Framing is credited as it is parsed, payload once the owner returns it.
a_body_is_credited_as_consumed() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    Headers = headers_frame(<<"/a">>),
    First = iolist_to_binary([Headers, data_frame(<<"12345">>)]),
    data(Conn, Fake, 0, First, false),
    _ = events(Conn),
    Framing = byte_size(First) - 5,
    ?assertEqual([{set_stream_flow_control, 0, {manual, Framing}}], credit(Fake)),
    ok = quic_h3:consume(Conn, 0, 2),
    ?assertEqual([{stream_consumed, 0, Framing + 2}], credit(Fake)),
    ok = quic_h3:consume(Conn, 0, 3),
    ?assertEqual([{stream_consumed, 0, Framing + 5}], credit(Fake)),
    stop(Conn, Fake).

%% The connection's window still waits for a body that came whole.
a_complete_body_is_owed_too() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    Whole = iolist_to_binary([headers_frame(<<"/a">>), data_frame(<<"12345">>)]),
    data(Conn, Fake, 0, Whole, true),
    _ = events(Conn),
    Framing = byte_size(Whole) - 5,
    ?assertEqual([{set_stream_flow_control, 0, {manual, Framing}}], credit(Fake)),
    ok = quic_h3:consume(Conn, 0, 5),
    ?assertEqual([{stream_consumed, 0, Framing + 5}], credit(Fake)),
    stop(Conn, Fake).

%% Nothing is kept for the owner, so max_buffered_body does not apply.
bodies_are_not_buffered() ->
    {Fake, Conn} = start(?OWNER_OPTS#{max_buffered_body => 0}),
    Body = binary:copy(<<"x">>, 1000),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    data(Conn, Fake, 0, data_frame(Body), false),
    ?assertMatch([{request, 0, _, _, _}, {data, 0, Body, false}], events(Conn)),
    ?assertEqual(#{}, quic_h3_connection:test_stream_data_buffers(state(Conn))),
    stop(Conn, Fake).

%% An empty DATA frame has nothing to consume, so no credit would hold back
%% a client that sends only those: the reader does not hear of them.
empty_pieces_are_not_sent() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    data(Conn, Fake, 0, [data_frame(<<>>) || _ <- lists:seq(1, 1000)], false),
    data(Conn, Fake, 0, [data_frame(<<"a1">>), data_frame(<<>>)], false),
    data(Conn, Fake, 0, data_frame(<<>>), true),
    ?assertMatch(
        [{request, 0, _, _, _}, {data, 0, <<"a1">>, false}, {data, 0, <<>>, true}], events(Conn)
    ),
    stop(Conn, Fake).

%% The request comes before the SETTINGS and the owner answers it at once:
%% the answer goes out once the SETTINGS are in, and so does a GOAWAY.
an_answer_before_settings_is_not_lost() ->
    {Fake, Conn} = start_without_settings(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), true),
    ?assertMatch(
        [{request, 0, _, _, _}, {data, 0, <<>>, true}],
        [E || E <- events(Conn), is_stream_event(E)]
    ),
    ok = quic_h3:goaway(Conn),
    Answer = gen_statem:send_request(Conn, {respond, 0, 200, [], <<"ok">>}),
    ?assertEqual(timeout, gen_statem:wait_response(Answer, 100)),
    settings(Conn, Fake),
    ?assertEqual({reply, ok}, gen_statem:wait_response(Answer, 1000)),
    ?assert(lists:member({goaway_sent, 4}, events(Conn))),
    stop(Conn, Fake).

%% A request that waits for SETTINGS keeps its body and trailers behind it.
deferred_events_keep_their_order() ->
    {Fake, Conn} = start_without_settings(?OWNER_OPTS#{defer_requests_until_settings => true}),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    data(Conn, Fake, 0, data_frame(<<"a1">>), false),
    data(Conn, Fake, 0, trailers_frame(), true),
    ?assertEqual([], events(Conn)),
    settings(Conn, Fake),
    ?assertMatch(
        [
            {request, 0, _, _, _},
            {data, 0, <<"a1">>, false},
            {trailers, 0, _},
            {data, 0, <<>>, true}
        ],
        [E || E <- events(Conn), is_stream_event(E)]
    ),
    stop(Conn, Fake).

resets_reach_the_owner() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, [headers_frame(<<"/a">>), data_frame(<<"a1">>)], false),
    _ = events(Conn),
    Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
    ?assertEqual([{stream_reset, 0, ?REQUEST_CANCELLED}], events(Conn)),
    ?assertEqual({error, unknown_stream}, quic_h3:consume(Conn, 0, 2)),
    ?assertEqual(#{}, streams(Conn)),
    stop(Conn, Fake).

%% The client wants no response, but may go on with the request.
a_stopped_request_is_read_on() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
    data(Conn, Fake, 0, data_frame(<<"a1">>), true),
    ?assertMatch(
        [
            {request, 0, _, _, _},
            {stop_sending, 0, ?REQUEST_CANCELLED},
            {data, 0, <<"a1">>, true}
        ],
        events(Conn)
    ),
    ?assertEqual(#{}, streams(Conn)),
    stop(Conn, Fake).

%% One stream goes to another process on `auto' credit, as a WebSocket
%% does, and comes back to the owner, manual, when that process ends.
the_owner_takes_a_stream_back() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/ws">>), false),
    data(Conn, Fake, 4, headers_frame(<<"/upload">>), false),
    _ = events(Conn),
    _ = credit(Fake),
    Session = relay(),
    ok = quic_h3:set_stream_handler(Conn, 0, Session, #{flow_control => auto}),
    ?assertEqual([{set_stream_flow_control, 0, auto}], credit(Fake)),
    data(Conn, Fake, 0, data_frame(<<"ws">>), false),
    data(Conn, Fake, 4, data_frame(<<"up">>), false),
    ?assertEqual([{data, 4, <<"up">>, false}], events(Conn)),
    ?assertEqual({data, 0, <<"ws">>, false}, relayed(Session)),
    _ = credit(Fake),
    exit(Session, kill),
    wait_until(fun() ->
        quic_h3_connection:test_stream_handlers(state(Conn)) =:= #{}
    end),
    ?assertMatch([{set_stream_flow_control, 0, {manual, _}}], credit(Fake)),
    data(Conn, Fake, 0, data_frame(<<"back">>), false),
    ?assertEqual([{data, 0, <<"back">>, false}], events(Conn)),
    stop(Conn, Fake).

%% What the owner was given and has not consumed is still owed after a
%% handler came and went: nobody consumed anything.
a_handler_passing_through_grants_nothing() ->
    {Fake, Conn, Framing} = start_owing(32768),
    ok = quic_h3:set_stream_handler(Conn, 0, self(), #{flow_control => manual}),
    ok = quic_h3:unset_stream_handler(Conn, 0),
    Handler = relay(),
    ok = quic_h3:set_stream_handler(Conn, 0, Handler),
    end_handler(exit, Conn, Handler),
    ?assertEqual([], credit(Fake)),
    ok = quic_h3:consume(Conn, 0, 768),
    ?assertEqual([{stream_consumed, 0, Framing + 768}], credit(Fake)),
    ok = quic_h3:consume(Conn, 0, 32000),
    ?assertEqual([{stream_consumed, 0, Framing + 32768}], credit(Fake)),
    stop(Conn, Fake).

%% A handler that leaves, by unset_stream_handler/2 or by ending, gives back
%% credit for what it was given. The owner's bytes stay owed.
what_a_handler_held_is_released_when_it_leaves() ->
    [
        begin
            {Fake, Conn, Framing} = start_owing(100),
            Handler = relay(),
            ok = quic_h3:set_stream_handler(Conn, 0, Handler, #{flow_control => manual}),
            Piece = data_frame(binary:copy(<<"h">>, 1000)),
            data(Conn, Fake, 0, Piece, false),
            {data, 0, _, false} = relayed(Handler),
            ?assertEqual([], credit(Fake)),
            end_handler(How, Conn, Handler),
            Received = Framing + 100 + byte_size(Piece),
            ?assertEqual([{stream_consumed, 0, Received - 100}], credit(Fake)),
            ok = quic_h3:consume(Conn, 0, 100),
            ?assertEqual([{stream_consumed, 0, Received}], credit(Fake)),
            stop(Conn, Fake)
        end
     || How <- [unset, exit]
    ].

%% A handler consuming its own bytes leaves the owner's owed when it goes;
%% one that consumes more than it was given was passed some of them.
each_consumes_its_own_first() ->
    [
        begin
            {Fake, Conn, Framing} = start_owing(100),
            ok = quic_h3:set_stream_handler(Conn, 0, self(), #{flow_control => manual}),
            Handler = relay(),
            ok = quic_h3:set_stream_handler(Conn, 0, Handler),
            Piece = data_frame(binary:copy(<<"h">>, 1000)),
            data(Conn, Fake, 0, Piece, false),
            {data, 0, _, false} = relayed(Handler),
            Handler ! {consume, Conn, 0, Bytes},
            {consumed, ok} = relayed(Handler),
            _ = credit(Fake),
            end_handler(unset, Conn, Handler),
            _ = credit(Fake),
            ok = quic_h3:consume(Conn, 0, 100),
            Received = Framing + 100 + byte_size(Piece),
            ?assertEqual(
                [{stream_consumed, 0, Received} || OwnerLeft > 0], credit(Fake)
            ),
            #{0 := Stream} = streams(Conn),
            ?assertEqual({0, 0}, owed(Stream)),
            stop(Conn, Fake)
        end
     || {Bytes, OwnerLeft} <- [{1000, 100}, {1040, 60}, {1100, 0}]
    ].

%% Replacing a manual handler changes who is given what comes next, and
%% nothing about what is owed.
a_new_handler_takes_over_what_is_owed() ->
    {Fake, Conn, Framing} = start_owing(100),
    [First, Second] = [relay(), relay()],
    ok = quic_h3:set_stream_handler(Conn, 0, First, #{flow_control => manual}),
    Piece = data_frame(binary:copy(<<"h">>, 1000)),
    data(Conn, Fake, 0, Piece, false),
    {data, 0, _, false} = relayed(First),
    ok = quic_h3:set_stream_handler(Conn, 0, Second, #{flow_control => manual}),
    exit(First, kill),
    _ = events(Conn),
    ?assertEqual([], credit(Fake)),
    #{0 := Stream} = streams(Conn),
    ?assertEqual({1100, 100}, owed(Stream)),
    end_handler(exit, Conn, Second),
    Received = Framing + 100 + byte_size(Piece),
    ?assertEqual([{stream_consumed, 0, Received - 100}], credit(Fake)),
    stop(Conn, Fake).

%% On `auto' QUIC credits what is delivered, and consume/3 earns nothing.
%% Back with the owner, the stream is held to what the owner still owes.
owed_bytes_outlive_a_handler_on_auto() ->
    [
        begin
            {Fake, Conn, Framing} = start_owing(100),
            Handler = relay(),
            ok = quic_h3:set_stream_handler(Conn, 0, Handler, #{flow_control => auto}),
            ?assertEqual([{set_stream_flow_control, 0, auto}], credit(Fake)),
            Piece = data_frame(binary:copy(<<"h">>, 1000)),
            data(Conn, Fake, 0, Piece, false),
            {data, 0, _, false} = relayed(Handler),
            %% The handler's own count changes nothing, the owner's does.
            Handler ! {consume, Conn, 0, 1000},
            {consumed, ok} = relayed(Handler),
            ok = quic_h3:consume(Conn, 0, 30),
            ?assertEqual([], credit(Fake)),
            end_handler(How, Conn, Handler),
            Received = Framing + 100 + byte_size(Piece),
            ?assertEqual(
                [{set_stream_flow_control, 0, {manual, Received - 70}}], credit(Fake)
            ),
            ok = quic_h3:consume(Conn, 0, 70),
            ?assertEqual([{stream_consumed, 0, Received}], credit(Fake)),
            stop(Conn, Fake)
        end
     || How <- [unset, exit]
    ].

an_auto_handler_replaced_by_a_manual_one() ->
    {Fake, Conn, Framing} = start_owing(100),
    [First, Second] = [relay(), relay()],
    ok = quic_h3:set_stream_handler(Conn, 0, First, #{flow_control => auto}),
    ok = quic_h3:set_stream_handler(Conn, 0, Second, #{flow_control => manual}),
    ?assertEqual(
        [{set_stream_flow_control, 0, auto}, {set_stream_flow_control, 0, {manual, Framing}}],
        credit(Fake)
    ),
    #{0 := Stream} = streams(Conn),
    ?assertEqual({100, 100}, owed(Stream)),
    stop(Conn, Fake).

%% The owner reads on after its answer, so nothing watches it for that.
answering_leaves_no_monitor() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    _ = events(Conn),
    Before = monitors(Conn),
    ok = quic_h3:respond(Conn, 0, 200, [], <<"ok">>),
    ?assertEqual(Before, monitors(Conn)),
    data(Conn, Fake, 0, data_frame(<<"a1">>), true),
    ?assertEqual([{data, 0, <<"a1">>, true}], events(Conn)),
    ?assertEqual(#{}, streams(Conn)),
    stop(Conn, Fake).

the_peer_closing_is_told() ->
    {Fake, Conn} = start(?OWNER_OPTS),
    data(Conn, Fake, 0, headers_frame(<<"/a">>), false),
    _ = events(Conn),
    Mon = monitor(process, Conn),
    Conn ! {quic, Fake, {closed, {peer_closed, application, ?REQUEST_CANCELLED, <<>>}}},
    receive
        {quic_h3, Conn, Event} ->
            ?assertEqual(
                {closed, {peer_closed, application, ?REQUEST_CANCELLED, <<>>}}, Event
            )
    after 500 -> error(not_told)
    end,
    receive
        {'DOWN', Mon, process, Conn, Reason} -> ?assertEqual(normal, Reason)
    after 500 -> error(still_running)
    end,
    exit(Fake, kill).

%%====================================================================
%% Real connections
%%====================================================================

real_connection_test_() ->
    [
        {atom_to_list(Name), {timeout, 60, Case}}
     || {Name, Case} <- [
            {a_slow_owner_holds_each_upload, fun a_slow_owner_holds_each_upload/0},
            {one_stream_handed_to_a_process, fun one_stream_handed_to_a_process/0},
            {handlers_passing_through_let_nothing_in,
                fun handlers_passing_through_let_nothing_in/0},
            {client_cancel_and_close, fun client_cancel_and_close/0},
            {accept_takes_the_options, fun accept_takes_the_options/0},
            {undefined_is_none, fun undefined_is_none/0},
            {bad_options_are_refused, fun bad_options_are_refused/0}
        ]
    ].

%% Concurrent uploads each stop after one stream window while the owner
%% consumes nothing, a GET is answered meanwhile, and every byte arrives
%% once it does.
a_slow_owner_holds_each_upload() ->
    with_owner_server(#{}, fun(Port) ->
        Conn = connect(Port),
        Server = server_conn(),
        Uploads = [upload(Conn, body(?UPLOAD)) || _ <- [1, 2, 3]],
        Held = collect(Server, 1000, #{}),
        ?assertEqual(lists:sort(Uploads), lists:sort(maps:keys(Held))),
        [?assert(iolist_size(B) > 0) || B <- maps:values(Held)],
        [?assert(iolist_size(B) =< ?WINDOW) || B <- maps:values(Held)],
        {ok, Get} = quic_h3:request(Conn, headers(<<"GET">>, <<"/get">>)),
        receive
            {quic_h3, Server, {request, Get, <<"GET">>, <<"/get">>, _, true}} -> ok
        after ?WAIT_MS -> error(no_get)
        end,
        ok = quic_h3:respond(Server, Get, 200, [], <<"hello">>),
        ?assertEqual({200, <<"hello">>}, response(Conn, Get)),
        [ok = quic_h3:consume(Server, Id, iolist_size(B)) || {Id, B} <- maps:to_list(Held)],
        Whole = consume_all(Server, Held, Uploads),
        [?assert(iolist_to_binary(maps:get(Id, Whole)) =:= body(?UPLOAD)) || Id <- Uploads],
        [ok = quic_h3:respond(Server, Id, 200, [], <<"done">>) || Id <- Uploads],
        [?assertEqual({200, <<"done">>}, response(Conn, Id)) || Id <- Uploads],
        ok = quic_h3:close(Conn)
    end).

%% The stream handed over runs on `auto' while the owner still holds
%% another.
one_stream_handed_to_a_process() ->
    with_owner_server(#{}, fun(Port) ->
        Conn = connect(Port),
        Server = server_conn(),
        {ok, Ws} = quic_h3:request(Conn, headers(<<"POST">>, <<"/ws">>), #{end_stream => false}),
        receive
            {quic_h3, Server, {request, Ws, _, _, _, false}} -> ok
        after ?WAIT_MS -> error(no_request)
        end,
        Test = self(),
        Session = spawn_link(fun() -> Test ! {session, read_auto(Server, Ws, [])} end),
        ok = quic_h3:set_stream_handler(Server, Ws, Session, #{flow_control => auto}),
        _ = spawn_link(fun() -> send_body(Conn, Ws, body(?UPLOAD)) end),
        Held = upload(Conn, body(?UPLOAD)),
        receive
            {session, Body} -> ?assert(Body =:= body(?UPLOAD))
        after ?WAIT_MS -> error(session_stalled)
        end,
        #{Held := Got} = collect(Server, 1000, #{}),
        ?assert(iolist_size(Got) =< ?WINDOW),
        ok = quic_h3:close(Conn)
    end).

%% Handlers that come and go while the owner consumes nothing do not let
%% the client send past its window.
handlers_passing_through_let_nothing_in() ->
    with_owner_server(#{}, fun(Port) ->
        Conn = connect(Port),
        Server = server_conn(),
        Id = upload(Conn, body(?UPLOAD)),
        #{Id := Held} = collect(Server, 500, #{}),
        lists:foreach(
            fun(_) ->
                ok = quic_h3:set_stream_handler(Server, Id, self(), #{flow_control => manual}),
                ok = quic_h3:unset_stream_handler(Server, Id)
            end,
            lists:seq(1, 5)
        ),
        ?assertEqual(#{}, collect(Server, 500, #{})),
        ok = quic_h3:consume(Server, Id, iolist_size(Held)),
        #{Id := Whole} = consume_all(Server, #{Id => Held}, [Id]),
        ?assert(Whole =:= body(?UPLOAD)),
        ok = quic_h3:close(Conn)
    end).

client_cancel_and_close() ->
    with_owner_server(#{}, fun(Port) ->
        Conn = connect(Port),
        Server = server_conn(),
        {ok, Id} = quic_h3:request(Conn, headers(<<"POST">>, <<"/x">>), #{end_stream => false}),
        receive
            {quic_h3, Server, {request, Id, _, _, _, false}} -> ok
        after ?WAIT_MS -> error(no_request)
        end,
        ok = quic_h3:cancel(Conn, Id),
        receive
            {quic_h3, Server, {stream_reset, Id, Code}} ->
                ?assertEqual(?REQUEST_CANCELLED, Code)
        after ?WAIT_MS -> error(no_reset)
        end,
        ok = quic_h3:close(Conn),
        receive
            {quic_h3, Server, {closed, Reason}} -> ?assertEqual(normal, Reason)
        after ?WAIT_MS -> error(not_closed)
        end
    end).

accept_takes_the_options() ->
    {ok, _} = application:ensure_all_started(quic),
    Test = self(),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = unique_name(),
    {ok, _} = quic:start_server(Name, 0, #{
        cert => Cert,
        key => Key,
        alpn => [<<"h3">>],
        stream_reset_final_size => true,
        alpn_handler => fun(QuicConn, <<"h3">>) ->
            Opts = ?OWNER_OPTS#{request_end_stream => true, owner => Test},
            quic_h3:accept(QuicConn, Opts)
        end
    }),
    try
        {ok, Port} = quic:get_server_port(Name),
        Conn = connect(Port),
        Server = server_conn(),
        Id = upload(Conn, <<"body">>),
        ?assertEqual(#{Id => <<"body">>}, consume_all(Server, #{}, [Id])),
        ok = quic_h3:respond(Server, Id, 200, [], <<"ok">>),
        ?assertEqual({200, <<"ok">>}, response(Conn, Id)),
        ok = quic_h3:close(Conn)
    after
        quic:stop_server(Name)
    end.

bad_options_are_refused() ->
    Bad = {request_end_stream, yes},
    ?assertEqual({error, {bad_opts, Bad}}, quic_h3:accept(self(), maps:from_list([Bad]))),
    ?assertError(
        {bad_opts, Bad}, quic_h3:start_server(unique_name(), 0, maps:from_list([Bad]))
    ).

%% An explicit `undefined' is `none'; a handler left out is the default one.
undefined_is_none() ->
    with_server(#{handler => undefined}, fun(Conn, Server) ->
        Id = upload(Conn, <<"body">>),
        ?assertEqual(#{Id => <<"body">>}, consume_all(Server, #{}, [Id]))
    end),
    with_server(#{}, fun(Conn, _Server) ->
        {ok, Id} = quic_h3:request(Conn, headers(<<"GET">>, <<"/">>)),
        ?assertEqual({404, <<"Not Found">>}, response(Conn, Id))
    end).

%%====================================================================
%% Helpers: fake QUIC
%%====================================================================

start(Opts) ->
    {Fake, Conn} = start_without_settings(Opts),
    settings(Conn, Fake),
    _ = events(Conn),
    {Fake, Conn}.

start_without_settings(Opts) ->
    Test = self(),
    Fake = spawn(fun() -> fake_quic_loop(Test) end),
    {ok, Conn} = gen_statem:start(quic_h3_connection, {server, Fake, Opts, Test}, []),
    Conn ! {quic, Fake, {connected, #{}}},
    _ = sys:get_state(Conn),
    {Fake, Conn}.

settings(Conn, Fake) ->
    Type = quic_h3_frame:encode_stream_type(control),
    Settings = quic_h3_frame:encode_settings(#{}),
    Conn ! {quic, Fake, {stream_data, 2, <<Type/binary, Settings/binary>>, false}},
    _ = sys:get_state(Conn),
    ok.

data(Conn, Fake, StreamId, Data, Fin) ->
    Conn ! {quic, Fake, {stream_data, StreamId, iolist_to_binary(Data), Fin}},
    ok.

%% What the owner, this process, has been sent once Conn has read all it
%% was given.
events(Conn) ->
    _ = sys:get_state(Conn),
    flush_events(Conn).

flush_events(Conn) ->
    receive
        {quic_h3, Conn, Event} -> [Event | flush_events(Conn)]
    after 0 -> []
    end.

is_stream_event(Event) ->
    is_tuple(Event) andalso lists:member(element(1, Event), [request, data, trailers]).

%% The receive credit asked of QUIC for request streams since last time.
credit(Fake) ->
    Fake ! {report, self()},
    receive
        {credit, Fake, Credit} -> Credit
    after 500 -> error(no_report)
    end.

fake_quic_loop(Test) ->
    fake_quic_loop(Test, []).

fake_quic_loop(Test, Credit) ->
    receive
        {report, From} ->
            From ! {credit, self(), lists:reverse(Credit)},
            fake_quic_loop(Test, []);
        {'$gen_cast', {Kind, StreamId, _} = Cast} when
            StreamId band 2 =:= 0,
            (Kind =:= set_stream_flow_control orelse Kind =:= stream_consumed)
        ->
            fake_quic_loop(Test, [Cast | Credit]);
        _ ->
            fake_quic_loop(Test, Credit)
    end.

state(Conn) ->
    {_, State} = sys:get_state(Conn),
    State.

streams(Conn) ->
    quic_h3_connection:test_streams(state(Conn)).

monitors(Conn) ->
    {monitors, Monitors} = process_info(Conn, monitors),
    lists:sort(Monitors).

%% A request with Size bytes of body given to the owner, none consumed; also
%% the offset consumed so far, which is the framing.
start_owing(Size) ->
    {Fake, Conn} = start(?OWNER_OPTS#{request_end_stream => true}),
    First = iolist_to_binary([
        headers_frame(<<"/a">>), data_frame(binary:copy(<<"o">>, Size))
    ]),
    data(Conn, Fake, 0, First, false),
    [{request, 0, _, _, _, false}, {data, 0, _, false}] = events(Conn),
    Framing = byte_size(First) - Size,
    ?assertEqual([{set_stream_flow_control, 0, {manual, Framing}}], credit(Fake)),
    {Fake, Conn, Framing}.

end_handler(unset, Conn, _Handler) ->
    ok = quic_h3:unset_stream_handler(Conn, 0);
end_handler(exit, Conn, Handler) ->
    exit(Handler, kill),
    wait_until(fun() ->
        quic_h3_connection:test_stream_handlers(state(Conn)) =:= #{}
    end).

owed(#h3_stream{unconsumed = Owed, owner_unconsumed = OwnerOwed}) ->
    {Owed, OwnerOwed}.

%% Passes the events of its stream back to the test.
relay() ->
    Test = self(),
    spawn(fun() -> relay_loop(Test) end).

relay_loop(Test) ->
    receive
        {quic_h3, _, Event} ->
            Test ! {relayed, self(), Event},
            relay_loop(Test);
        {consume, Conn, StreamId, Bytes} ->
            Test ! {relayed, self(), {consumed, quic_h3:consume(Conn, StreamId, Bytes)}},
            relay_loop(Test)
    end.

relayed(Session) ->
    receive
        {relayed, Session, Event} -> Event
    after 500 -> error(nothing_relayed)
    end.

wait_until(Check) ->
    wait_until(Check, 100).

wait_until(_Check, 0) ->
    error(never_true);
wait_until(Check, Tries) ->
    Check() orelse
        begin
            timer:sleep(10),
            wait_until(Check, Tries - 1)
        end.

stop(Conn, Fake) ->
    exit(Conn, kill),
    exit(Fake, kill),
    ok.

headers_frame(Path) ->
    quic_h3_frame:encode({headers, quic_qpack:encode(headers(<<"POST">>, Path))}).

trailers_frame() ->
    quic_h3_frame:encode({headers, quic_qpack:encode([{<<"x-sum">>, <<"1">>}])}).

data_frame(Payload) ->
    quic_h3_frame:encode({data, Payload}).

%%====================================================================
%% Helpers: real connections
%%====================================================================

%% A connection made to a server whose connection_handler returns Opts,
%% with this process as the owner.
with_server(Opts, F) ->
    Test = self(),
    with_owner_server(#{connection_handler => fun(_) -> Opts#{owner => Test} end}, fun(Port) ->
        Conn = connect(Port),
        F(Conn, server_conn()),
        ok = quic_h3:close(Conn)
    end).

%% A server whose connections this process owns.
with_owner_server(Extra, F) ->
    {ok, _} = application:ensure_all_started(quic),
    Test = self(),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    Name = unique_name(),
    Opts = #{
        cert => Cert,
        key => Key,
        quic_opts => #{
            max_stream_data_bidi_remote => ?WINDOW,
            max_data => 16 * ?UPLOAD,
            max_receive_window => 16 * ?UPLOAD
        },
        connection_handler => fun(_QuicConn) ->
            ?OWNER_OPTS#{owner => Test, request_end_stream => true}
        end
    },
    {ok, _} = quic_h3:start_server(Name, 0, maps:merge(Opts, Extra)),
    try
        {ok, Port} = quic:get_server_port(Name),
        F(Port)
    after
        quic_h3:stop_server(Name)
    end.

unique_name() ->
    list_to_atom("h3_owner_dispatch_" ++ integer_to_list(erlang:unique_integer([positive]))).

connect(Port) ->
    {ok, Conn} = quic_h3:connect("127.0.0.1", Port, #{verify => false, sync => true}),
    Conn.

%% The server's side of the connection just made: it says `connected' to
%% its owner.
server_conn() ->
    receive
        {quic_h3, Server, connected} -> Server
    after ?WAIT_MS -> error(no_server_connection)
    end.

upload(Conn, Body) ->
    {ok, Id} = quic_h3:request(Conn, headers(<<"POST">>, <<"/upload">>), #{end_stream => false}),
    _ = spawn_link(fun() -> send_body(Conn, Id, Body) end),
    Id.

send_body(Conn, Id, Body) when byte_size(Body) =< ?PIECE ->
    send(Conn, Id, Body, true);
send_body(Conn, Id, Body) ->
    <<Piece:?PIECE/binary, Rest/binary>> = Body,
    ok = send(Conn, Id, Piece, false),
    send_body(Conn, Id, Rest).

send(Conn, Id, Data, Fin) ->
    case quic_h3:send_data(Conn, Id, Data, Fin) of
        {error, send_queue_full} ->
            timer:sleep(10),
            send(Conn, Id, Data, Fin);
        ok ->
            ok
    end.

%% Body by stream until none has come for Quiet ms.
collect(Server, Quiet, Acc) ->
    receive
        {quic_h3, Server, {data, Id, Data, _Fin}} ->
            collect(Server, Quiet, Acc#{Id => [maps:get(Id, Acc, []), Data]})
    after Quiet -> Acc
    end.

%% The rest of each body, consumed piece by piece.
consume_all(_Server, Acc, []) ->
    maps:map(fun(_, Body) -> iolist_to_binary(Body) end, Acc);
consume_all(Server, Acc, Open) ->
    receive
        {quic_h3, Server, {data, Id, Data, Fin}} ->
            ok = quic_h3:consume(Server, Id, byte_size(Data)),
            Left =
                case Fin of
                    true -> lists:delete(Id, Open);
                    false -> Open
                end,
            consume_all(Server, Acc#{Id => [maps:get(Id, Acc, []), Data]}, Left)
    after ?WAIT_MS -> error({stalled, Open})
    end.

read_auto(Server, Id, Acc) ->
    receive
        {quic_h3, Server, {data, Id, Data, true}} -> iolist_to_binary([Acc, Data]);
        {quic_h3, Server, {data, Id, Data, false}} -> read_auto(Server, Id, [Acc, Data])
    end.

headers(Method, Path) ->
    [
        {<<":method">>, Method},
        {<<":scheme">>, <<"https">>},
        {<<":path">>, Path},
        {<<":authority">>, <<"localhost">>}
    ].

response(Conn, Id) ->
    receive
        {quic_h3, Conn, {response, Id, Status, _}} -> {Status, response_body(Conn, Id, [])}
    after ?WAIT_MS -> no_response
    end.

response_body(Conn, Id, Acc) ->
    receive
        {quic_h3, Conn, {data, Id, Data, true}} -> iolist_to_binary([Acc, Data]);
        {quic_h3, Conn, {data, Id, Data, false}} -> response_body(Conn, Id, [Acc, Data])
    after ?WAIT_MS -> {stalled, iolist_size(Acc)}
    end.

%% Repeats with a prime period, so a piece dropped or moved shows up.
body(Size) ->
    Block = <<<<((I * 7) rem 256)>> || I <- lists:seq(1, 4093)>>,
    binary:part(binary:copy(Block, Size div 4093 + 1), 0, Size).
