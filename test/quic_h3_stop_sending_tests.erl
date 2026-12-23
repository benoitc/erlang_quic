%%% -*- erlang -*-
%%%
%%% The peer's STOP_SENDING ends our half of a stream: a stopped request
%%% whose body is in leaves nothing behind, one stopped before it was
%%% dispatched starts no handler, and one still being read goes on being
%%% read (RFC 9114 Section 4.1.1, RFC 9000 Section 3.5).

-module(quic_h3_stop_sending_tests).

-include_lib("eunit/include/eunit.hrl").

-define(REQUEST_CANCELLED, 16#010c).
-define(NO_ERROR, 16#0100).
-define(FRAME_ERROR, 16#0106).
-define(STREAM_CREATION_ERROR, 16#0103).

with_meck(Fun) ->
    {setup,
        fun() ->
            meck:new(quic, [passthrough]),
            meck:expect(quic, set_owner_sync, fun(_, _) -> ok end),
            meck:expect(quic, safe_close, fun(_) -> ok end),
            meck:expect(quic, safe_close, fun(_, _, _) -> ok end),
            meck:expect(quic, datagram_max_size, fun(_) -> 0 end),
            Uni = counters:new(1, []),
            meck:expect(quic, open_unidirectional_stream, fun(_) ->
                counters:add(Uni, 1, 1),
                {ok, (counters:get(Uni, 1) - 1) * 4 + 3}
            end),
            meck:expect(quic, send_data, fun(_, _, _, _) -> ok end),
            meck:expect(quic, reset_stream, fun(_, _, _) -> ok end),
            meck:expect(quic, stop_sending, fun(_, _, _) -> ok end)
        end,
        fun(_) -> meck:unload(quic) end, Fun}.

%%====================================================================
%% After the request
%%====================================================================

stopped_requests_leave_nothing_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Ids = lists:seq(0, 396, 4),
        [
            begin
                Conn ! {quic, Fake, {stream_opened, Id}},
                Conn ! {quic, Fake, {stream_data, Id, request(<<"/slow">>, <<"abc">>), true}},
                Conn ! {quic, Fake, {stop_sending, Id, ?REQUEST_CANCELLED}}
            end
         || Id <- Ids
        ],
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_streams/1)),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_stream_data_buffers/1)),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_unread_streams/1)),
        stop(Conn, Fake)
    end).

pending_response_headers_go_with_the_stream_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<>>), true}},
        _ = handler(),
        ok = quic_h3:send_response(Conn, 0, 200, []),
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_pending_response_headers/1)),
        stop(Conn, Fake)
    end).

%% A process that registered for the stream still gets the rest of the
%% body, and its response calls fail without harm.
registered_handler_reads_on_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<"a">>), false}},
        _ = handler(),
        {ok, [{<<"a">>, false}]} = quic_h3:set_stream_handler(Conn, 0, self()),
        ?assertMatch({request, 0, _, _, _}, event(Conn)),
        Conn ! {quic, Fake, {stop_sending, 0, ?NO_ERROR}},
        ?assertEqual({stop_sending, 0, ?NO_ERROR}, event(Conn)),
        ?assertEqual({error, stream_closed}, quic_h3:send_response(Conn, 0, 200, [])),
        ?assertEqual({error, stream_closed}, quic_h3:respond(Conn, 0, 200, [], <<"x">>)),
        ?assertEqual({error, stream_closed}, quic_h3:send_data(Conn, 0, <<"x">>, true)),
        ?assertEqual({error, stream_closed}, quic_h3:send_trailers(Conn, 0, [{<<"x">>, <<"y">>}])),
        Conn ! {quic, Fake, {stream_data, 0, data_frame(<<"b">>), false}},
        ?assertEqual({data, 0, <<"b">>, false}, event(Conn)),
        Conn ! {quic, Fake, {stream_data, 0, data_frame(<<"c">>), true}},
        ?assertEqual({data, 0, <<"c">>, true}, event(Conn)),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_streams/1)),
        ?assertEqual({error, unknown_stream}, quic_h3:send_response(Conn, 0, 200, [])),
        ?assertNot(meck:called(quic, stop_sending, '_')),
        stop(Conn, Fake)
    end).

%% The stop comes while a frame is only partly in.
stop_within_a_frame_keeps_its_bytes_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<"a">>), false}},
        _ = handler(),
        {ok, [{<<"a">>, false}]} = quic_h3:set_stream_handler(Conn, 0, self()),
        Trailers = [{<<"x-sum">>, binary:copy(<<"~">>, 300)}],
        Frame = quic_h3_frame:encode_headers(quic_qpack:encode(Trailers)),
        [First, Second | Rest] = [<<B>> || <<B>> <= Frame],
        Send = fun(Bytes) -> Conn ! {quic, Fake, {stream_data, 0, Bytes, false}} end,
        Send(data_frame(<<"b">>)),
        [Send(B) || B <- [First, Second | lists:sublist(Rest, 100)]],
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        [Send(B) || B <- lists:nthtail(100, Rest)],
        Conn ! {quic, Fake, {stream_data, 0, <<>>, true}},
        ?assertMatch({request, 0, _, _, _}, event(Conn)),
        ?assertEqual({data, 0, <<"b">>, false}, event(Conn)),
        ?assertEqual({stop_sending, 0, ?REQUEST_CANCELLED}, event(Conn)),
        ?assertEqual({trailers, 0, Trailers}, event(Conn)),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_streams/1)),
        stop(Conn, Fake)
    end).

%% Without a request handler the owner may still register and read.
owner_can_register_after_the_stop_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{handler => undefined}),
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/">>, <<"a">>), false}},
        ?assertMatch({request, 0, _, _, _}, event(Conn)),
        Conn ! {quic, Fake, {stop_sending, 0, ?NO_ERROR}},
        ?assertEqual({stop_sending, 0, ?NO_ERROR}, event(Conn)),
        Conn ! {quic, Fake, {stream_data, 0, data_frame(<<"b">>), false}},
        ?assertEqual(
            {ok, [{<<"a">>, false}, {<<"b">>, false}]},
            quic_h3:set_stream_handler(Conn, 0, self())
        ),
        stop(Conn, Fake)
    end).

%% The stop ends the only process that would have read the body, so the
%% rest is not kept: the client is asked to stop sending it.
unread_body_is_not_kept_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<"a">>), false}},
        Conn ! {quic, Fake, {stream_data, 4, request(<<"/slow">>, <<>>), false}},
        _ = [handler(), handler()],
        [Conn ! {quic, Fake, {stop_sending, Id, ?REQUEST_CANCELLED}} || Id <- [0, 4]],
        Conn ! {quic, Fake, {stream_data, 0, data_frame(<<"b">>), false}},
        Conn ! {quic, Fake, {stream_data, 4, data_frame(<<"b">>), false}},
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_stream_data_buffers/1)),
        ?assert(meck:called(quic, stop_sending, ['_', 0, ?REQUEST_CANCELLED])),
        ?assert(meck:called(quic, stop_sending, ['_', 4, ?REQUEST_CANCELLED])),
        [Conn ! {quic, Fake, {stream_data, Id, <<>>, true}} || Id <- [0, 4]],
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_streams/1)),
        stop(Conn, Fake)
    end).

%%====================================================================
%% Before the request is dispatched
%%====================================================================

stop_before_the_request_starts_no_handler_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_opened, 0}},
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<"abc">>), true}},
        ?assertMatch({request, 0, _, _, _}, event(Conn)),
        ?assertEqual({stop_sending, 0, ?REQUEST_CANCELLED}, event(Conn)),
        assert_nothing_left(Conn),
        stop(Conn, Fake)
    end).

stop_before_a_reset_is_forgotten_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        Conn ! {quic, Fake, {stream_opened, 0}},
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        Conn ! {quic, Fake, {stream_reset, 0, ?REQUEST_CANCELLED}},
        assert_nothing_left(Conn),
        stop(Conn, Fake)
    end).

stop_within_the_headers_starts_no_handler_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{}),
        <<Head:5/binary, Tail/binary>> = request(<<"/slow">>, <<>>),
        Conn ! {quic, Fake, {stream_data, 0, Head, false}},
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        Conn ! {quic, Fake, {stream_data, 0, Tail, true}},
        assert_nothing_left(Conn),
        stop(Conn, Fake)
    end).

stopped_deferred_request_starts_no_handler_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start(#{defer_requests_until_settings => true}),
        Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<"abc">>), true}},
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        Conn ! {quic, Fake, {stream_data, 4, request(<<"/slow">>, <<>>), false}},
        Conn ! {quic, Fake, {stop_sending, 4, ?REQUEST_CANCELLED}},
        settings(Fake, Conn),
        ?assertEqual([4], maps:keys(state(Conn, fun quic_h3_connection:test_streams/1))),
        Conn ! {quic, Fake, {stream_data, 4, <<>>, true}},
        assert_nothing_left(Conn),
        stop(Conn, Fake)
    end).

%% RFC 9204 Section 2.1.2: the HEADERS wait for the encoder stream.
stopped_blocked_request_starts_no_handler_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{
            settings => #{qpack_max_table_capacity => 4096, qpack_blocked_streams => 10}
        }),
        %% :method GET, :scheme https, :path /, :authority a, and the first
        %% dynamic table entry (Required Insert Count 1).
        Block = <<2, 0, 16#D1, 16#D7, 16#C1, 16#50, 1, $a, 16#80>>,
        %% Set Dynamic Table Capacity 4096
        Type = quic_h3_frame:encode_stream_type(qpack_encoder),
        Conn ! {quic, Fake, {stream_data, 6, <<Type/binary, 16#3F, 16#E1, 16#1F>>, false}},
        Conn ! {quic, Fake, {stream_data, 0, quic_h3_frame:encode_headers(Block), true}},
        ?assertEqual([0], maps:keys(state(Conn, fun quic_h3_connection:test_blocked_streams/1))),
        Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
        Conn ! {quic, Fake, {stream_data, 6, <<2#010:3, 3:5, "x-a", 1, $v>>, false}},
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_blocked_streams/1)),
        ?assertMatch({request, 0, _, _, _}, event(Conn)),
        assert_nothing_left(Conn),
        stop(Conn, Fake)
    end).

%% The body has started when the stop comes, and the trailers wait for the
%% encoder stream, with and without the client's FIN behind them.
stop_with_blocked_trailers_test_() ->
    [
        with_meck(fun() ->
            {Fake, Conn} = start_server(#{
                settings => #{qpack_max_table_capacity => 4096, qpack_blocked_streams => 10}
            }),
            Type = quic_h3_frame:encode_stream_type(qpack_encoder),
            Conn ! {quic, Fake, {stream_data, 6, <<Type/binary, 16#3F, 16#E1, 16#1F>>, false}},
            Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<"abc">>), false}},
            _ = handler(),
            %% the first dynamic table entry (Required Insert Count 1)
            Trailers = quic_h3_frame:encode_headers(<<2, 0, 16#80>>),
            Conn ! {quic, Fake, {stream_data, 0, Trailers, Fin}},
            ?assertEqual(
                [0], maps:keys(state(Conn, fun quic_h3_connection:test_blocked_streams/1))
            ),
            Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
            ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_blocked_streams/1)),
            %% Stream Cancellation for stream 0
            ?assert(meck:called(quic, send_data, ['_', '_', <<16#40>>, false])),
            ?assertEqual(not Fin, meck:called(quic, stop_sending, '_')),
            Conn ! {quic, Fake, {stream_data, 6, <<2#010:3, 3:5, "x-a", 1, $v>>, false}},
            Fin orelse (Conn ! {quic, Fake, {stream_data, 0, <<>>, true}}),
            assert_nothing_left(Conn),
            stop(Conn, Fake)
        end)
     || Fin <- [false, true]
    ].

%% However the stream is cut and wherever the stop falls, or with none and
%% a handler that answers and leaves, nothing stays once the FIN is in, and
%% only a client that is still sending is asked to stop.
any_cut_leaves_nothing_test_() ->
    {timeout, 60,
        with_meck(fun() ->
            rand:seed(exsss, 1),
            Answer = fun(Conn, Id, _, _, _) -> quic_h3:respond(Conn, Id, 200, [], <<>>) end,
            {Fake, Conn} = start_server(#{handler => Answer}),
            Trailers = quic_h3_frame:encode_headers(quic_qpack:encode([{<<"x">>, <<"y">>}])),
            Whole = iolist_to_binary([
                request(<<"/">>, <<"abc">>), data_frame(<<"defg">>), data_frame(<<"h">>), Trailers
            ]),
            [
                begin
                    Pieces = cut(Whole),
                    At = rand:uniform(length(Pieces) + 1) - 1,
                    {Before, After} = lists:split(At, Pieces),
                    [Conn ! {quic, Fake, {stream_data, Id, B, F}} || {B, F} <- Before],
                    rand:uniform(3) =:= 1 orelse
                        (Conn ! {quic, Fake, {stop_sending, Id, ?REQUEST_CANCELLED}}),
                    [Conn ! {quic, Fake, {stream_data, Id, B, F}} || {B, F} <- After]
                end
             || Id <- lists:seq(0, 4 * 499, 4)
            ],
            wait_empty(Conn, 100),
            ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_stream_data_buffers/1)),
            ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_blocked_streams/1)),
            stop(Conn, Fake)
        end)}.

%% The rest of the body, and trailers, come with the FIN.
last_delivery_after_a_stop_test_() ->
    Trailers = quic_h3_frame:encode_headers(quic_qpack:encode([{<<"x">>, <<"y">>}])),
    [
        with_meck(fun() ->
            {Fake, Conn} = start_server(#{}),
            Conn ! {quic, Fake, {stream_data, 0, request(<<"/slow">>, <<>>), false}},
            _ = handler(),
            Conn ! {quic, Fake, {stop_sending, 0, ?REQUEST_CANCELLED}},
            Rest = <<(data_frame(<<"a">>))/binary, Last/binary>>,
            Conn ! {quic, Fake, {stream_data, 0, Rest, true}},
            assert_nothing_left(Conn),
            ?assertNot(meck:called(quic, stop_sending, '_')),
            stop(Conn, Fake)
        end)
     || Last <- [<<>>, data_frame(<<"b">>), Trailers]
    ].

%%====================================================================
%% Claimed streams
%%====================================================================

%% QUIC says nothing when a claimed stream is over in both directions, so
%% the claims of ended streams are checked against it now and then.
ended_claims_are_forgotten_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{stream_type_handler => fun(_, _, _) -> claim end}),
        [
            Conn ! {quic, Fake, {stream_data, Id, <<16#40, 16#41, "x">>, true}}
         || Id <- lists:seq(0, 4000, 4)
        ],
        ?assert(map_size(state(Conn, fun quic_h3_connection:test_claimed_streams/1)) < 128),
        stop(Conn, Fake)
    end).

claim_lives_while_quic_has_the_stream_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{stream_type_handler => fun(_, _, _) -> claim end}),
        [
            Conn ! {quic, Fake, {stream_data, Id, <<16#40, 16#41, "x">>, true}}
         || Id <- lists:seq(0, 4000, 4)
        ],
        ?assert(is_map_key(0, state(Conn, fun quic_h3_connection:test_claimed_streams/1))),
        flush(Conn),
        Conn ! {quic, Fake, {stop_sending, 0, 7}},
        ?assertEqual({stream_type_stop_sending, bidi, 0, 7}, event(Conn)),
        stop(Conn, Fake)
    end).

%% What QUIC sent before it said the stream is gone still finds the claim.
stop_queued_during_the_check_reaches_the_owner_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{stream_type_handler => fun(_, _, _) -> claim end}),
        ok = sys:suspend(Conn),
        [
            Conn ! {quic, Fake, {stream_data, Id, <<16#40, 16#41, "x">>, true}}
         || Id <- lists:seq(4, 512, 4)
        ],
        Conn ! {quic, Fake, {stop_sending, 512, 7}},
        ok = sys:resume(Conn),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_claimed_streams/1)),
        ?assertEqual({stream_type_stop_sending, bidi, 512, 7}, stopped(Conn)),
        stop(Conn, Fake)
    end).

stop_before_the_claim_is_passed_on_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{stream_type_handler => fun(_, _, _) -> claim end}),
        Conn ! {quic, Fake, {stream_opened, 0}},
        Conn ! {quic, Fake, {stop_sending, 0, 7}},
        Conn ! {quic, Fake, {stream_data, 0, <<16#40, 16#41, "x">>, false}},
        ?assertEqual({stream_type_open, bidi, 0, 16#41}, event(Conn)),
        ?assertEqual({stream_type_stop_sending, bidi, 0, 7}, event(Conn)),
        ?assertEqual({stream_type_data, bidi, 0, <<"x">>, false}, event(Conn)),
        stop(Conn, Fake)
    end).

%% RFC 9114 Section 7.1: a stream that ends inside a frame, here in its
%% type, closes the connection, as it does with no stream type handler.
half_a_stream_type_closes_the_connection_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{stream_type_handler => fun(_, _, _) -> claim end}),
        Conn ! {quic, Fake, {stream_data, 0, <<16#40>>, true}},
        ?assertMatch({error, ?FRAME_ERROR, _}, event(Conn)),
        stop(Conn, Fake)
    end).

stream_ending_in_its_type_is_forgotten_test_() ->
    with_meck(fun() ->
        {Fake, Conn} = start_server(#{stream_type_handler => fun(_, _, _) -> claim end}),
        Conn ! {quic, Fake, {stream_opened, 0}},
        Conn ! {quic, Fake, {stream_data, 0, <<>>, true}},
        assert_nothing_left(Conn),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_bidi_type_buffers/1)),
        stop(Conn, Fake)
    end).

%% A client ends its half too, which gives the server its stream back.
client_resets_a_stream_ending_in_its_type_test_() ->
    with_meck(fun() ->
        meck:expect(quic, has_early_keys, fun(_) -> false end),
        Fake = spawn(fun fake_quic_loop/0),
        Opts = #{stream_type_handler => fun(_, _, _) -> claim end},
        {ok, Conn} = gen_statem:start(
            quic_h3_connection, {client, Fake, <<"example.com">>, 443, Opts, self()}, []
        ),
        ok = quic_h3_connection:prime(Conn),
        Conn ! {quic, Fake, {connected, #{}}},
        Type = quic_h3_frame:encode_stream_type(control),
        Settings = quic_h3_frame:encode_settings(#{}),
        Conn ! {quic, Fake, {stream_data, 3, <<Type/binary, Settings/binary>>, false}},
        Conn ! {quic, Fake, {stream_opened, 1}},
        Conn ! {quic, Fake, {stream_data, 1, <<16#40>>, true}},
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_bidi_type_buffers/1)),
        ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_unread_streams/1)),
        ?assert(meck:called(quic, reset_stream, ['_', 1, ?STREAM_CREATION_ERROR])),
        stop(Conn, Fake)
    end).

%%====================================================================
%% Helpers
%%====================================================================

start_server(Opts) ->
    {Fake, Conn} = start(Opts),
    settings(Fake, Conn),
    {Fake, Conn}.

start(Opts) ->
    Test = self(),
    Handler = fun(_Conn, _StreamId, _Method, _Path, _Headers) ->
        Test ! {handler, self()},
        receive
        after infinity -> ok
        end
    end,
    Fake = spawn(fun fake_quic_loop/0),
    {ok, Conn} = gen_statem:start(
        quic_h3_connection, {server, Fake, maps:merge(#{handler => Handler}, Opts), Test}, []
    ),
    Conn ! {quic, Fake, {connected, #{}}},
    {Fake, Conn}.

settings(Fake, Conn) ->
    Type = quic_h3_frame:encode_stream_type(control),
    Settings = quic_h3_frame:encode_settings(#{}),
    Conn ! {quic, Fake, {stream_data, 2, <<Type/binary, Settings/binary>>, false}},
    {connected, _} = sys:get_state(Conn),
    flush(Conn).

flush(Conn) ->
    _ = sys:get_state(Conn),
    receive
        {quic_h3, Conn, Event} when element(1, Event) =/= request -> flush(Conn)
    after 0 -> ok
    end.

%% Asked twice: what the connection sent itself is then handled too.
state(Conn, Fun) ->
    _ = sys:get_state(Conn),
    {_, State} = sys:get_state(Conn),
    Fun(State).

assert_nothing_left(Conn) ->
    ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_streams/1)),
    ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_stream_data_buffers/1)),
    ?assertEqual(#{}, state(Conn, fun quic_h3_connection:test_unread_streams/1)),
    receive
        {handler, _} -> error(handler_started)
    after 50 -> ok
    end.

cut(<<>>) ->
    [{<<>>, true}];
cut(Bytes) ->
    case rand:uniform(60) of
        N when N >= byte_size(Bytes) ->
            [{Bytes, true}];
        N ->
            <<Piece:N/binary, Rest/binary>> = Bytes,
            [{Piece, false} | cut(Rest)]
    end.

wait_empty(Conn, Tries) ->
    case state(Conn, fun quic_h3_connection:test_streams/1) of
        Streams when map_size(Streams) =:= 0 -> ok;
        Streams when Tries =:= 0 -> error({left, Streams});
        _ ->
            timer:sleep(20),
            wait_empty(Conn, Tries - 1)
    end.

handler() ->
    receive
        {handler, Pid} -> Pid
    after 1000 -> error(handler_not_run)
    end.

event(Conn) ->
    receive
        {quic_h3, Conn, Event} when element(1, Event) =/= connected -> Event
    after 1000 -> none
    end.

stopped(Conn) ->
    receive
        {quic_h3, Conn, {stream_type_stop_sending, _, _, _} = Event} -> Event;
        {quic_h3, Conn, {stop_sending, _, _} = Event} -> Event
    after 1000 -> none
    end.

request(Path, Body) ->
    Block = quic_qpack:encode([
        {<<":method">>, <<"POST">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"example.com">>},
        {<<":path">>, Path}
    ]),
    Headers = quic_h3_frame:encode({headers, Block}),
    case Body of
        <<>> -> Headers;
        _ -> <<Headers/binary, (data_frame(Body))/binary>>
    end.

data_frame(Body) ->
    iolist_to_binary(quic_h3_frame:encode({data, Body})).

stop(Conn, Fake) ->
    exit(Conn, kill),
    exit(Fake, kill),
    ok.

%% Answers the calls made straight to quic_connection. Stream 0 is the one
%% it still has.
fake_quic_loop() ->
    receive
        {'$gen_call', From, {consume, StreamId, 0}} when StreamId =/= 0 ->
            gen_statem:reply(From, {error, unknown_stream});
        {'$gen_call', From, _} ->
            gen_statem:reply(From, ok);
        _ ->
            ok
    end,
    fake_quic_loop().
