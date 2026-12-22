%%% -*- erlang -*-
%%%
%%% Cost of an ACK frame that acknowledges nothing in the sent queue.
%%%
%%% One packet can carry hundreds of ACK frames, so quic_loss:on_ack_received/4
%%% is paid per frame. When the oldest packet in flight is above Largest
%%% Acknowledged the frame decides nothing, and the depth of the sent queue
%%% must not enter into its cost.
%%%
%%% Reductions, not wall clock: they are deterministic and do not pick up
%%% load from the rest of the run.
-module(quic_loss_ack_cost_tests).

-include_lib("eunit/include/eunit.hrl").

%% With the head taken out and put back, 4000 packets in flight cost
%% many times what 100 cost; with a peek both cost the same.
-define(CALLS, 200).
-define(SENT_AT, 1000000).

stale_ack_cost_does_not_follow_queue_depth_test() ->
    Small = measure(100),
    Large = measure(4000),
    ?assert(Large < Small * 2).

%% Each depth is measured in its own process so that building the state
%% does not land in the count.
measure(Depth) ->
    {Pid, MRef} = spawn_monitor(fun() ->
        State = with_in_flight(Depth),
        {reductions, Before} = erlang:process_info(self(), reductions),
        ok = ack(State, ?CALLS),
        {reductions, After} = erlang:process_info(self(), reductions),
        exit({ok, After - Before})
    end),
    receive
        {'DOWN', MRef, process, Pid, {ok, Reductions}} -> Reductions
    end.

ack(_State, 0) ->
    ok;
ack(State, N) ->
    {State1, [], [], _} = quic_loss:on_ack_received(app, State, {ack, 1, 0, 0, []}, ?SENT_AT),
    ack(State1, N - 1).

%% Depth packets in flight, sent after packet 1 was acknowledged.
with_in_flight(Depth) ->
    S0 = quic_loss:on_packet_sent(app, quic_loss:new(), 1, 1200, true, [], ?SENT_AT),
    S1 = quic_loss:on_packet_sent(app, S0, 2, 1200, true, [], ?SENT_AT),
    {S2, _Acked, _Lost, _Meta} = quic_loss:on_ack_received(
        app, S1, {ack, 1, 0, 0, []}, ?SENT_AT
    ),
    lists:foldl(
        fun(PN, S) -> quic_loss:on_packet_sent(app, S, PN, 1200, true, [], ?SENT_AT) end,
        S2,
        lists:seq(3, Depth + 1)
    ).
