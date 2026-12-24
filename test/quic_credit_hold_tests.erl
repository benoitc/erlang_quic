%%% -*- erlang -*-
%%%
%%% Receive credit held back by the owner (the `hold_credit' connect
%%% option, used by quic_dist on a dial until the distribution handshake
%%% is done).
%%%
%%% While held nothing the peer sends earns it credit, so it stays within
%%% the limits of the handshake. The release grants what waited, and the
%%% connection limit the hold was given.

-module(quic_credit_hold_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(S, quic_connection_test_support).
-define(W, 65536).
-define(MAX, (2 * ?W)).
-define(RESTORED, (16 * ?W)).
-define(SENT, (3 * ?W div 4)).
%% Server-initiated, as seen by the client the test state plays.
-define(PEER_BIDI, 1).
-define(PEER_UNI, 3).

%% The option's value is advertised; `max_data' waits for the release.
option_advertises_the_held_window_test() ->
    ?assertEqual(
        {?W, ?RESTORED}, quic_connection:held_window(#{max_data => ?RESTORED, hold_credit => ?W})
    ),
    ?assertEqual({1000, 1000}, quic_connection:held_window(#{max_data => 1000, hold_credit => ?W})),
    ?assertEqual({?RESTORED, undefined}, quic_connection:held_window(#{max_data => ?RESTORED})).

held_delivery_earns_no_credit_test() ->
    S = deliver(held(), ?PEER_BIDI, ?SENT),
    ?assertEqual(?W, S#state.max_data_local),
    ?assertEqual(?W, maps:get(max, ?S:stream_recv(S, ?PEER_BIDI))),
    ?assert(sets:is_element(?PEER_BIDI, S#state.credit_withheld)).

%% The fence: without the hold the same delivery raises both limits.
delivery_without_hold_earns_credit_test() ->
    S = deliver(peer(), ?PEER_BIDI, ?SENT),
    ?assert(S#state.max_data_local > ?W),
    ?assert(maps:get(max, ?S:stream_recv(S, ?PEER_BIDI)) > ?W).

held_stream_that_ends_earns_no_streams_test() ->
    S = finish(held(), ?PEER_UNI),
    ?assertEqual(10, S#state.max_streams_uni_local),
    ?assertEqual(?W, S#state.max_data_local).

stream_that_ends_without_hold_earns_a_stream_test() ->
    S = finish(peer(), ?PEER_UNI),
    ?assertEqual(11, S#state.max_streams_uni_local).

release_grants_what_waited_test() ->
    S = release(finish(deliver(held(), ?PEER_BIDI, ?SENT), ?PEER_UNI)),
    ?assertEqual(undefined, S#state.credit_hold),
    ?assertEqual(?RESTORED, S#state.max_data_local),
    ?assert(maps:get(max, ?S:stream_recv(S, ?PEER_BIDI)) > ?W),
    ?assertEqual(11, S#state.max_streams_uni_local),
    ?assert(sets:is_empty(S#state.credit_withheld)).

release_never_lowers_the_limit_test() ->
    S0 = held(),
    S = release(S0#state{max_data_local = 2 * ?RESTORED}),
    ?assertEqual(2 * ?RESTORED, S#state.max_data_local).

release_without_hold_changes_nothing_test() ->
    ?assertEqual(
        keep_state_and_data,
        quic_connection:handle_common_event(cast, release_credit, connected, peer())
    ).

%% Before the connection is up there is no frame to send: the release
%% waits for it, and the hold and its window with it.
release_before_connected_waits_test() ->
    [
        ?assertEqual(
            {keep_state_and_data, postpone},
            quic_connection:handle_common_event(cast, release_credit, StateName, held())
        )
     || StateName <- [idle, handshaking]
    ].

%% A real client whose server never answers: the release stays queued
%% for the state change and the hold is still in place.
early_release_is_postponed_test() ->
    {ok, _} = application:ensure_all_started(quic),
    {ok, Silent} = gen_udp:open(0, [binary, {active, false}]),
    try
        {ok, Port} = inet:port(Silent),
        Opts = #{verify => false, max_data => ?RESTORED, hold_credit => ?W},
        {ok, Conn} = quic:connect({127, 0, 0, 1}, Port, Opts, self()),
        ok = quic_connection:release_credit(Conn),
        {StateName, S} = sys:get_state(Conn),
        ?assertNotEqual(connected, StateName),
        ?assertEqual(?RESTORED, S#state.credit_hold),
        ?assertEqual(?W, S#state.max_data_local),
        ?assertEqual([{cast, release_credit}], postponed(Conn)),
        quic:close(Conn)
    after
        gen_udp:close(Silent)
    end.

postponed(Conn) ->
    {status, _, _, [_, _, _, _, Items]} = sys:get_status(Conn),
    [E || {data, Data} <- Items, {"Postponed", Events} <- Data, E <- Events].

%% A client's receiver queue is sized from the window the peer will have,
%% also when the socket is rebound under a hold.
receiver_queue_is_sized_from_the_released_window_test() ->
    Held = held(),
    ?assertEqual(?W, Held#state.max_data_local),
    ?assertEqual(?RESTORED, quic_connection:recv_queue_window(Held)),
    ?assertEqual(?W, quic_connection:recv_queue_window(peer())).

%%====================================================================
%% Helpers
%%====================================================================

peer() ->
    S = ?S:state_for_peer_streams(?W, ?MAX),
    S#state{streams_credit_step = {1, 1}}.

held() ->
    (peer())#state{credit_hold = ?RESTORED}.

release(S0) ->
    {keep_state, S} = quic_connection:handle_common_event(cast, release_credit, connected, S0),
    flush(),
    S.

%% Size bytes from the peer, in 1000-byte frames.
deliver(S, StreamId, Size) ->
    deliver(S, StreamId, 0, Size).

deliver(S, _StreamId, _Offset, 0) ->
    flush(),
    S;
deliver(S, StreamId, Offset, Size) ->
    N = min(1000, Size),
    S1 = quic_connection:process_stream_data(
        StreamId, Offset, binary:copy(<<1>>, N), false, S
    ),
    deliver(S1, StreamId, Offset + N, Size - N).

finish(S, StreamId) ->
    S1 = quic_connection:process_stream_data(StreamId, 0, <<1>>, true, S),
    flush(),
    S1.

flush() ->
    receive
        {quic, _, _} -> flush()
    after 0 -> ok
    end.
