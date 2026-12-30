%%% -*- erlang -*-
%%%
%%% Stream data waiting to be sent: each stream's data stays in offset
%%% order, and streams are served by urgency, then entry by entry in the
%%% order the data was queued.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_stream_queue_tests).

-include_lib("eunit/include/eunit.hrl").

-define(Q, quic_stream_queue).

entries_are_served_in_the_order_they_were_queued_test() ->
    Q = fill([{0, 0}, {4, 0}, {0, 10}, {8, 0}, {4, 10}]),
    ?assertEqual([{0, 0}, {4, 0}, {0, 10}, {8, 0}, {4, 10}], order(Q)).

urgent_streams_come_first_test() ->
    Q0 = ?Q:in(entry(4, 0), 5, ?Q:in(entry(0, 0), 3, ?Q:new())),
    Q = ?Q:in(entry(8, 0), 0, Q0),
    ?assertEqual([{8, 0}, {0, 0}, {4, 0}], order(Q)),
    ?assertMatch({0, {stream_data, 8, 0, _, _, _}}, ?Q:next(Q)).

%% The rest of an entry is served before anything else of its urgency.
the_rest_of_an_entry_is_next_test() ->
    {{stream_data, 0, 0, _, _, 10}, Q1} = ?Q:take(fill([{0, 0}, {4, 0}, {0, 10}])),
    Q2 = ?Q:put_back({stream_data, 0, 4, <<"rest..">>, false, 6}, 3, Q1),
    ?assertEqual([{0, 4}, {4, 0}, {0, 10}], order(Q2)).

%% Blocked, a stream leaves the others alone and still takes new data; let
%% go, it is served after what was queued meanwhile.
a_blocked_stream_comes_back_behind_test() ->
    Q1 = ?Q:block(0, fill([{0, 0}, {4, 0}])),
    Q2 = ?Q:in(entry(4, 10), 3, ?Q:in(entry(0, 10), 3, Q1)),
    ?assertEqual([{4, 0}, {4, 10}], order(Q2)),
    ?assertEqual([{0, 0}, {0, 10}], [{Id, O} || {_, Id, O, _, _, _} <- ?Q:blocked(Q2)]),
    ?assertEqual(Q2, ?Q:unblock(0, 0, Q2)),
    ?assertEqual([{4, 0}, {4, 10}, {0, 0}, {0, 10}], order(?Q:unblock(0, 1, Q2))).

a_fin_at_the_limit_is_let_go_test() ->
    Fin = {stream_data, 0, 10, <<>>, true, 0},
    Q = ?Q:block(0, ?Q:in(Fin, 3, ?Q:new())),
    ?assertEqual(empty, ?Q:next(?Q:unblock(0, 9, Q))),
    ?assertEqual({3, Fin}, ?Q:next(?Q:unblock(0, 10, Q))).

a_stream_changes_urgency_whole_test() ->
    Q0 = fill([{0, 0}, {4, 0}, {4, 10}]),
    ?assertEqual([{4, 0}, {4, 10}, {0, 0}], order(?Q:set_urgency(4, 1, Q0))),
    %% New data brings the urgency its stream has now.
    ?assertEqual([{4, 0}, {4, 10}, {4, 20}, {0, 0}], order(?Q:in(entry(4, 20), 1, Q0))),
    Blocked = ?Q:set_urgency(4, 1, ?Q:block(4, Q0)),
    ?assertEqual([{0, 0}], order(Blocked)),
    ?assertEqual([{4, 0}, {4, 10}, {0, 0}], order(?Q:unblock(4, 100, Blocked))),
    ?assertEqual(Q0, ?Q:set_urgency(12, 1, Q0)).

%% Entries without data are found past the ones with data, in every state
%% their stream can be in.
entries_without_data_test() ->
    Fin = {stream_data, 4, 0, <<>>, true, 0},
    Q0 = ?Q:in(Fin, 3, fill([{0, 0}])),
    ?assertEqual({3, Fin}, ?Q:next_empty(Q0)),
    ?assertEqual({5, Fin}, ?Q:next_empty(?Q:set_urgency(4, 5, Q0))),
    ?assertEqual(empty, ?Q:next_empty(?Q:block(4, Q0))),
    ?assertEqual({3, Fin}, ?Q:next_empty(?Q:unblock(4, 0, ?Q:block(4, Q0)))),
    {Fin, Q1} = ?Q:take_empty(Q0),
    ?assertEqual({empty, [{0, 0}]}, {?Q:next_empty(Q1), order(Q1)}),
    {0, 1, Q2} = ?Q:drop(4, Q0),
    ?assertEqual({empty, [{0, 0}]}, {?Q:next_empty(Q2), order(Q2)}),
    %% Behind its stream's data it is not first, until that is sent.
    Q3 = ?Q:in({stream_data, 0, 10, <<>>, true, 0}, 3, fill([{0, 0}])),
    ?assertEqual(empty, ?Q:next_empty(Q3)),
    {_, Q4} = ?Q:take(Q3),
    ?assertMatch({3, {stream_data, 0, 10, <<>>, true, 0}}, ?Q:next_empty(Q4)).

drop_and_truncate_test() ->
    Q = fill([{0, 0}, {4, 0}, {0, 10}, {0, 20}]),
    {30, 3, Dropped} = ?Q:drop(0, Q),
    ?assertEqual({[{4, 0}], false}, {order(Dropped), ?Q:is_member(0, Dropped)}),
    ?assertEqual({0, 0, Q}, ?Q:drop(8, Q)),
    {15, 1, Cut} = ?Q:truncate(0, 15, Q),
    ?assertEqual([{0, 0, 10}, {4, 0, 10}, {0, 10, 5}], [
        {Id, O, Size}
     || {_, Id, O, _, _, Size} <- ?Q:to_list(Cut)
    ]),
    {30, 3, Gone} = ?Q:truncate(0, 0, Q),
    ?assertEqual({undefined, 0}, {?Q:first_offset(0, Gone), ?Q:first_offset(4, Gone)}).

%% A cut entry loses its FIN: what it ended is not sent.
a_cut_entry_loses_its_fin_test() ->
    Q = ?Q:in({stream_data, 0, 0, <<"0123456789">>, true, 10}, 3, ?Q:new()),
    {0, 0, Same} = ?Q:truncate(0, 10, Q),
    ?assertMatch({3, {_, 0, 0, _, true, 10}}, ?Q:next(Same)),
    {6, 0, Cut} = ?Q:truncate(0, 4, Q),
    ?assertEqual({3, {stream_data, 0, 0, <<"0123">>, false, 4}}, ?Q:next(Cut)).

%% Any mix of new data, rests, blocking and urgency changes leaves each
%% stream in offset order, and every entry in the queue once.
random_operations_keep_offset_order_test_() ->
    {timeout, 60, fun() ->
        [
            begin
                _ = rand:seed(exsss, {Seed, Seed, Seed}),
                {Q, _} = lists:foldl(
                    fun(_, Acc) -> operate(rand:uniform(8), rand:uniform(4) * 4, Acc) end,
                    {?Q:new(), #{}},
                    lists:seq(1, 80)
                ),
                check(Seed, Q)
            end
         || Seed <- lists:seq(1, 500)
        ]
    end}.

operate(N, Id, {Q, Ends}) when N =< 4 ->
    End = maps:get(Id, Ends, 0),
    Size = rand:uniform(3) - 1,
    Entry = {stream_data, Id, End, binary:copy(<<"x">>, Size), false, Size},
    {?Q:in(Entry, rand:uniform(8) - 1, Q), Ends#{Id => End + Size}};
operate(5, Id, {Q, Ends}) ->
    {?Q:set_urgency(Id, rand:uniform(8) - 1, Q), Ends};
operate(6, Id, {Q, Ends}) ->
    case ?Q:is_member(Id, Q) of
        true -> {?Q:block(Id, Q), Ends};
        false -> {Q, Ends}
    end;
operate(7, Id, {Q, Ends}) ->
    {?Q:unblock(Id, maps:get(Id, Ends, 0), Q), Ends};
operate(8, _Id, {Q, Ends}) ->
    case ?Q:next(Q) of
        empty ->
            {Q, Ends};
        {Urgency, Entry} ->
            {Entry, Q1} = ?Q:take(Q),
            {_, Id, Offset, Data, Fin, Size} = Entry,
            case Size of
                2 ->
                    Rest = {stream_data, Id, Offset + 1, binary:part(Data, 1, 1), Fin, 1},
                    {?Q:put_back(Rest, Urgency, Q1), Ends};
                _ ->
                    {Q1, Ends}
            end
    end.

check(Seed, Q) ->
    Entries = ?Q:to_list(Q) ++ ?Q:blocked(Q),
    [
        begin
            Offsets = [O || {_, I, O, _, _, _} <- Entries, I =:= Id],
            ?assertEqual({Seed, Id, lists:sort(Offsets)}, {Seed, Id, Offsets}),
            ?assertEqual({Seed, Offsets =/= []}, {Seed, ?Q:is_member(Id, Q)})
        end
     || Id <- [4, 8, 12, 16]
    ].

%% The work per entry does not grow with what waits on the stream, nor
%% that of passing a blocked stream with what it holds.
work_does_not_grow_with_the_queue_test() ->
    Work = fun(N) ->
        Q0 = lists:foldl(
            fun(I, Q) -> ?Q:in(entry(0, I * 10), 3, Q) end, ?Q:new(), lists:seq(0, N)
        ),
        {_, Q1} = ?Q:take(Q0),
        true = erlang:garbage_collect(),
        {reductions, R0} = process_info(self(), reductions),
        Q2 = ?Q:in(entry(0, (N + 1) * 10), 3, Q1),
        Q3 = ?Q:block(0, Q2),
        Q4 = ?Q:set_urgency(0, 1, Q3),
        Q5 = ?Q:unblock(0, 11, Q4),
        {_, _} = ?Q:next(Q5),
        {reductions, R1} = process_info(self(), reductions),
        R1 - R0
    end,
    Small = Work(10),
    ?assert(Work(20000) < Small + 1000).

fill(Entries) ->
    lists:foldl(fun({Id, Offset}, Q) -> ?Q:in(entry(Id, Offset), 3, Q) end, ?Q:new(), Entries).

entry(Id, Offset) ->
    {stream_data, Id, Offset, <<"0123456789">>, false, 10}.

order(Q) ->
    [{Id, Offset} || {_, Id, Offset, _, _, _} <- ?Q:to_list(Q)].

has_fin_test() ->
    Open = fill([{0, 0}]),
    ?assertNot(?Q:has_fin(Open)),
    Ended = ?Q:in({stream_data, 0, 10, <<>>, true, 0}, 3, Open),
    ?assert(?Q:has_fin(Ended)),
    {_, _, Dropped} = ?Q:drop(0, Ended),
    ?assertNot(?Q:has_fin(Dropped)).
