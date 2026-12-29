%%% -*- erlang -*-
%%%
%%% When the peer acknowledges a stream's FIN, the send side is done once
%%% nothing below the final size is in flight or queued (RFC 9000
%%% Section 3.1). The send queue holds the data of every stream, so
%%% looking through it for each stream that finishes costs more as the
%%% queue grows. A stream that has sent everything below the final size
%%% and has no retransmission queued cannot have anything in it, and is
%%% settled without the scan.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_fin_ack_scan_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(S, quic_connection_test_support).
-define(FINAL, 100).
-define(QUEUED, 50).
-define(SCAN, {quic_connection, queued_below, 3}).

%%====================================================================
%% The scan is skipped when it cannot find anything
%%====================================================================

a_fully_sent_stream_is_settled_without_a_scan_test() ->
    {S1, Scans} = counting_scans(fun() ->
        quic_connection:settle_fin_ack(0, fully_sent())
    end),
    ?assertEqual(0, Scans),
    ?assertEqual(#{}, S1#state.pending_fin_reclaim),
    ?assert(send_done(S1, 0)),
    %% What the other streams have queued is left alone.
    ?assertEqual(?QUEUED, length([E || {4, _, _} = E <- ?S:queued_entries(S1)])).

%% A stream waiting for the rest of its data to be sent is not settled:
%% its own queue says so, without a scan.
a_stream_with_unsent_data_waits_test() ->
    S0 = ?S:queue_stream(fully_sent(), 0, 60, binary:copy(<<1>>, 40)),
    {S1, Scans} = counting_scans(fun() ->
        quic_connection:settle_fin_ack(0, with_highest(0, 60, S0))
    end),
    ?assertEqual(0, Scans),
    ?assertEqual(#{0 => ?FINAL}, S1#state.pending_fin_reclaim),
    ?assertNot(send_done(S1, 0)).

%% A lost packet's data is queued again below the stream's highest
%% offset. The stream waits for it, however the scan is arranged.
a_queued_retransmission_keeps_the_stream_waiting_test() ->
    S0 = quic_connection:enqueue_retransmit_stream(
        0, 20, binary:copy(<<1>>, 30), false, fully_sent()
    ),
    {S1, Scans} = counting_scans(fun() -> quic_connection:settle_fin_ack(0, S0) end),
    ?assertEqual(1, Scans),
    ?assertEqual(#{0 => ?FINAL}, S1#state.pending_fin_reclaim),
    ?assertNot(send_done(S1, 0)).

%% The retransmission is sent and acknowledged: the stream is done. It
%% was queued once, so the later look is made.
a_stream_that_was_retransmitted_is_still_settled_test() ->
    S0 = quic_connection:enqueue_retransmit_stream(
        0, 20, binary:copy(<<1>>, 30), false, fully_sent()
    ),
    S1 = quic_connection:settle_fin_ack(0, S0),
    {S2, Scans} = counting_scans(fun() ->
        quic_connection:complete_fin_reclaims(drop_queued(0, S1))
    end),
    ?assertEqual(1, Scans),
    ?assertEqual(#{}, S2#state.pending_fin_reclaim),
    ?assert(send_done(S2, 0)).

%% A stream that has not sent the bytes below a reset's reliable size
%% waits for them; one that has, does not.
reliable_size_below_the_highest_offset_needs_no_scan_test() ->
    {S1, Scans} = counting_scans(fun() ->
        quic_connection:finish_unless_pending(0, 80, fully_sent())
    end),
    ?assertEqual(0, Scans),
    ?assert(send_done(S1, 0)).

%%====================================================================
%% Helpers
%%====================================================================

%% Stream 0 has sent all of its ?FINAL bytes and its FIN; stream 4 has
%% ?QUEUED entries waiting behind a closed window.
fully_sent() ->
    S0 = ?S:state_with_send_streams([0, 4]),
    S1 = with_highest(0, ?FINAL, with_send_offset(0, ?FINAL, true, S0)),
    lists:foldl(
        fun(N, S) -> ?S:queue_stream(S, 4, N * 10, binary:copy(<<2>>, 10)) end,
        S1,
        lists:seq(0, ?QUEUED - 1)
    ).

with_send_offset(Sid, Offset, Fin, #state{streams = Streams} = S) ->
    #{Sid := St} = Streams,
    S#state{streams = Streams#{Sid := St#stream_state{send_offset = Offset, send_fin = Fin}}}.

with_highest(Sid, Offset, #state{streams = Streams} = S) ->
    #{Sid := St} = Streams,
    S#state{streams = Streams#{Sid := St#stream_state{send_highest = Offset}}}.

%% Take the stream's retransmission off the queue, as sending it would.
drop_queued(Sid, #state{send_queue = PQ} = S) ->
    Keep = fun(Bucket) ->
        queue:filter(fun(E) -> element(2, E) =/= Sid end, Bucket)
    end,
    S#state{send_queue = list_to_tuple([Keep(B) || B <- tuple_to_list(PQ)])}.

%% Run Fun and count the calls to queued_below/3, the scan of the queue.
counting_scans(Fun) ->
    1 = erlang:trace_pattern(?SCAN, true, [local, call_count]),
    try
        Result = Fun(),
        {call_count, Count} = erlang:trace_info(?SCAN, call_count),
        {Result, Count}
    after
        erlang:trace_pattern(?SCAN, false, [local, call_count])
    end.

send_done(#state{streams = Streams}, Sid) ->
    #{Sid := #stream_state{send_done = Done}} = Streams,
    Done.
