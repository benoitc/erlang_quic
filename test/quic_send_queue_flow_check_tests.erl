%%% -*- erlang -*-
%%%
%%% What the send queue checks before it sends an entry: the connection
%%% window and the stream window, in that order (RFC 9000 Section 4.1),
%%% and what queuing a write blocked by either does to the stream.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_send_queue_flow_check_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(S, quic_connection_test_support).

%%====================================================================
%% The check
%%====================================================================

an_entry_inside_both_windows_goes_ahead_test() ->
    ?assertEqual(ok, check(0, 0, 500, windows(1000, 5000))).

an_entry_past_the_stream_window_is_held_by_the_stream_test() ->
    ?assertEqual({blocked, {stream, 0}}, check(0, 600, 500, windows(1000, 5000))).

an_entry_past_the_connection_window_is_held_by_the_connection_test() ->
    ?assertEqual({blocked, connection}, check(0, 0, 500, windows(1000, 100))).

%% Both windows are short: the connection is the one named.
the_connection_window_is_checked_first_test() ->
    ?assertEqual({blocked, connection}, check(0, 600, 500, windows(1000, 100))).

%% Bytes below the stream's highest offset sent are counted already, so
%% only what lies beyond it uses connection credit.
bytes_already_counted_use_no_connection_credit_test() ->
    S = counted(0, 400, windows(1000, 500)),
    ?assertEqual(ok, check(0, 300, 200, S)),
    ?assertEqual({blocked, connection}, check(0, 300, 201, S)).

%% A stream the connection does not know has only the connection window.
an_unknown_stream_has_only_the_connection_window_test() ->
    S = windows(1000, 1000),
    ?assertEqual(ok, check(99, 0, 500, S)),
    ?assertEqual(ok, check(99, 0, 1000, S)),
    ?assertEqual({blocked, connection}, check(99, 0, 1001, S)).

%%====================================================================
%% Queuing a blocked write
%%====================================================================

queuing_a_write_moves_the_stream_send_offset_past_it_test() ->
    S0 = windows(1000, 5000),
    {ok, S1} = quic_connection:queue_blocked_send(0, 0, <<"data">>, false, 4, S0),
    ?assertEqual([{0, 0, 4}], ?S:queued_entries(S1)),
    #{0 := Before} = S0#state.streams,
    #{0 := After} = S1#state.streams,
    ?assertEqual(Before#stream_state{send_offset = 4}, After).

queuing_a_write_for_an_unknown_stream_leaves_the_streams_alone_test() ->
    S0 = windows(1000, 5000),
    {ok, S1} = quic_connection:queue_blocked_send(99, 0, <<"data">>, false, 4, S0),
    ?assertEqual([{99, 0, 4}], ?S:queued_entries(S1)),
    ?assertEqual(S0#state.streams, S1#state.streams).

%%====================================================================
%% Helpers
%%====================================================================

windows(StreamWindow, ConnWindow) ->
    ?S:state_with_send_windows([{0, 3, StreamWindow}], ConnWindow).

%% Stream Sid has sent up to Highest, all of it counted.
counted(Sid, Highest, #state{streams = Streams} = S) ->
    #{Sid := Stream} = Streams,
    S#state{
        streams = Streams#{Sid := Stream#stream_state{send_highest = Highest}},
        data_sent = Highest
    }.

check(StreamId, Offset, Size, State) ->
    quic_connection:check_send_queue_flow_control(StreamId, Offset, Size, State).
