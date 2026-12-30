%%% -*- erlang -*-
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @private Stream data accepted from the application and not sent yet.
%%%
%%% Each stream has one queue of its own, in offset order, and the
%%% schedule holds streams, not data: a stream is in it once, at the place
%%% of its first entry, while that entry may be sent. Whatever happens to a
%%% stream (its window closes or opens, its priority changes, an entry is
%%% split or put back) moves the stream, so its data cannot get out of
%%% order.
%%%
%%% Streams are served by urgency (RFC 9218), and within one urgency entry
%%% by entry in the order the entries were queued. A stream whose own window
%%% is closed leaves the schedule until unblock/3, and is served after what
%%% was queued in the meantime. Every operation on the send path is constant
%%% or logarithmic in the number of streams that may send.
%%%
%%% Streams whose first entry has no data, a FIN written alone, are also
%%% kept apart: no connection credit is needed for those.
-module(quic_stream_queue).

-export([
    new/0,
    in/3,
    put_back/3,
    next/1,
    take/1,
    next_empty/1,
    take_empty/1,
    block/2,
    unblock/3,
    set_urgency/3,
    is_member/2,
    first_offset/2,
    has_fin/1,
    drop/2,
    truncate/3,
    to_list/1,
    blocked/1
]).

-export_type([queue/0, entry/0, stream_id/0, urgency/0]).

-type stream_id() :: non_neg_integer().
-type urgency() :: 0..7.
%% Offset, data and FIN of one write, or of what is left of it, and the
%% data's size.
-type entry() ::
    {stream_data, stream_id(), Offset :: non_neg_integer(), binary(), Fin :: boolean(),
        Size :: non_neg_integer()}.

-record(stream, {
    %% {Number, Entry}, numbered as they were queued, in offset order.
    entries :: queue:queue({integer(), entry()}),
    urgency :: urgency(),
    %% The stream's place in the schedule: the number it is served at.
    place :: integer() | blocked,
    %% The number at which the stream last came back into the schedule. Its
    %% entries queued before that are served from there.
    since = 0 :: integer()
}).

-record(queue, {
    streams = #{} :: #{stream_id() => #stream{}},
    schedule = gb_sets:new() :: gb_sets:set({urgency(), integer(), stream_id()}),
    %% The part of the schedule whose first entry has no data.
    empty = gb_sets:new() :: gb_sets:set({urgency(), integer(), stream_id()}),
    %% Last number given at the back, and at the front.
    back = 0 :: integer(),
    front = 0 :: integer()
}).

-opaque queue() :: #queue{}.

%% @doc An empty queue.
-spec new() -> queue().
new() ->
    #queue{}.

%% @doc Add new data. It goes behind what its stream has waiting.
-spec in(entry(), urgency(), queue()) -> queue().
in({stream_data, StreamId, _, _, _, _} = Entry, Urgency, #queue{streams = Streams} = Q) ->
    Number = Q#queue.back + 1,
    Q1 = Q#queue{back = Number},
    case Streams of
        #{StreamId := #stream{entries = Entries} = S} ->
            S1 = S#stream{entries = insert({Number, Entry}, Entries)},
            set_urgency(StreamId, Urgency, replace(StreamId, S, S1, Q1));
        #{} ->
            schedule(StreamId, first_entry(Number, Entry, Urgency), Q1)
    end.

%% @doc Return the unsent rest of an entry take/1 gave. Its stream is
%% served next again.
-spec put_back(entry(), urgency(), queue()) -> queue().
put_back({stream_data, StreamId, _, _, _, _} = Entry, Urgency, #queue{streams = Streams} = Q) ->
    Number = Q#queue.front - 1,
    Q1 = Q#queue{front = Number},
    case Streams of
        #{StreamId := #stream{entries = Entries} = S} ->
            S1 = S#stream{
                entries = insert({Number, Entry}, Entries), urgency = Urgency, place = Number
            },
            move(StreamId, S, S1, Q1);
        #{} ->
            schedule(StreamId, first_entry(Number, Entry, Urgency), Q1)
    end.

%% @doc The entry to send next, with its urgency.
-spec next(queue()) -> {urgency(), entry()} | empty.
next(#queue{schedule = Schedule} = Q) ->
    first(Schedule, Q).

%% @doc As next/1, among the streams whose first entry has no data.
-spec next_empty(queue()) -> {urgency(), entry()} | empty.
next_empty(#queue{empty = Empty} = Q) ->
    first(Empty, Q).

first(Schedule, #queue{streams = Streams}) ->
    case gb_sets:is_empty(Schedule) of
        true ->
            empty;
        false ->
            {Urgency, _Place, StreamId} = gb_sets:smallest(Schedule),
            #{StreamId := #stream{entries = Entries}} = Streams,
            {_Number, Entry} = queue:get(Entries),
            {Urgency, Entry}
    end.

%% @doc Remove the entry next/1 shows.
-spec take(queue()) -> {entry(), queue()}.
take(#queue{schedule = Schedule} = Q) ->
    take_first(gb_sets:smallest(Schedule), Q).

%% @doc Remove the entry next_empty/1 shows.
-spec take_empty(queue()) -> {entry(), queue()}.
take_empty(#queue{empty = Empty} = Q) ->
    take_first(gb_sets:smallest(Empty), Q).

take_first({_Urgency, _Place, StreamId}, #queue{streams = Streams} = Q) ->
    #{StreamId := #stream{entries = Entries} = S} = Streams,
    {{value, {_Number, Entry}}, Entries1} = queue:out(Entries),
    Q1 = unschedule(StreamId, S, Q),
    case queue:peek(Entries1) of
        empty ->
            {Entry, forget(StreamId, Q1)};
        {value, {Number, _}} ->
            Place = max(S#stream.since, Number),
            {Entry, schedule(StreamId, S#stream{entries = Entries1, place = Place}, Q1)}
    end.

%% @doc Take a stream out of the schedule: its window is closed.
-spec block(stream_id(), queue()) -> queue().
block(StreamId, #queue{streams = Streams} = Q) ->
    #{StreamId := S} = Streams,
    move(StreamId, S, S#stream{place = blocked}, Q).

%% @doc The stream's window is now Max: a blocked stream whose first entry
%% it has room for, or for part of it, is scheduled again.
-spec unblock(stream_id(), non_neg_integer(), queue()) -> queue().
unblock(StreamId, Max, #queue{streams = Streams} = Q) ->
    case Streams of
        #{StreamId := #stream{place = blocked} = S} ->
            {Offset, Size} = first_range(S),
            case Offset < Max orelse Offset + Size =< Max of
                true ->
                    Number = Q#queue.back + 1,
                    S1 = S#stream{place = Number, since = Number},
                    schedule(StreamId, S1, Q#queue{back = Number});
                false ->
                    Q
            end;
        #{} ->
            Q
    end.

%% @doc Move a stream, with all it has waiting, to another urgency.
-spec set_urgency(stream_id(), urgency(), queue()) -> queue().
set_urgency(StreamId, Urgency, #queue{streams = Streams} = Q) ->
    case Streams of
        #{StreamId := #stream{urgency = Urgency}} ->
            Q;
        #{StreamId := S} ->
            move(StreamId, S, S#stream{urgency = Urgency}, Q);
        #{} ->
            Q
    end.

%% @doc Whether the stream has data waiting.
-spec is_member(stream_id(), queue()) -> boolean().
is_member(StreamId, #queue{streams = Streams}) ->
    is_map_key(StreamId, Streams).

%% @doc The lowest offset the stream has waiting.
-spec first_offset(stream_id(), queue()) -> non_neg_integer() | undefined.
first_offset(StreamId, #queue{streams = Streams}) ->
    case Streams of
        #{StreamId := S} ->
            element(1, first_range(S));
        #{} ->
            undefined
    end.

%% @doc Whether the end of a stream is still waiting.
-spec has_fin(queue()) -> boolean().
has_fin(#queue{streams = Streams}) ->
    lists:any(
        fun(#stream{entries = Entries}) ->
            {_Number, {stream_data, _, _, _, Fin, _}} = queue:last(Entries),
            Fin
        end,
        maps:values(Streams)
    ).

%% @doc Drop all a stream has waiting: the bytes and entries dropped.
-spec drop(stream_id(), queue()) -> {non_neg_integer(), non_neg_integer(), queue()}.
drop(StreamId, #queue{streams = Streams} = Q) ->
    case Streams of
        #{StreamId := #stream{entries = Entries} = S} ->
            Q1 = unschedule(StreamId, S, Q),
            Bytes = queue:fold(fun({_, E}, Sum) -> Sum + element(6, E) end, 0, Entries),
            {Bytes, queue:len(Entries), forget(StreamId, Q1)};
        #{} ->
            {0, 0, Q}
    end.

%% @doc Keep only a stream's data below Size, without its FIN if any was
%% cut: the bytes and entries dropped.
-spec truncate(stream_id(), non_neg_integer(), queue()) ->
    {non_neg_integer(), non_neg_integer(), queue()}.
truncate(StreamId, Size, #queue{streams = Streams} = Q) ->
    case Streams of
        #{StreamId := #stream{entries = Entries} = S} ->
            {Kept, Bytes, Count} = truncate_entries(queue:to_list(Entries), Size, [], 0, 0),
            case Kept of
                [] ->
                    {Bytes, Count, forget(StreamId, unschedule(StreamId, S, Q))};
                _ ->
                    S1 = S#stream{entries = queue:from_list(Kept)},
                    {Bytes, Count, replace(StreamId, S, S1, Q)}
            end;
        #{} ->
            {0, 0, Q}
    end.

truncate_entries([], _Size, Kept, Bytes, Count) ->
    {lists:reverse(Kept), Bytes, Count};
truncate_entries([{Number, Entry} | Rest], Size, Kept, Bytes, Count) ->
    {stream_data, StreamId, Offset, Data, _Fin, DataSize} = Entry,
    case {Offset >= Size, Offset + DataSize =< Size} of
        {true, _} ->
            truncate_entries(Rest, Size, Kept, Bytes + DataSize, Count + 1);
        {false, true} ->
            truncate_entries(Rest, Size, [{Number, Entry} | Kept], Bytes, Count);
        {false, false} ->
            Keep = Size - Offset,
            %% Keep is 1 or more, so an entry with data stays one.
            Cut = {stream_data, StreamId, Offset, binary:part(Data, 0, Keep), false, Keep},
            truncate_entries(Rest, Size, [{Number, Cut} | Kept], Bytes + DataSize - Keep, Count)
    end.

%% @doc Every entry of the streams that may send, in the order they are
%% served. For tests and inspection.
-spec to_list(queue()) -> [entry()].
to_list(Q) ->
    case next(Q) of
        empty ->
            [];
        {_, _} ->
            {Entry, Q1} = take(Q),
            [Entry | to_list(Q1)]
    end.

%% @doc Every entry of the blocked streams, by stream. For tests and
%% inspection.
-spec blocked(queue()) -> [entry()].
blocked(#queue{streams = Streams}) ->
    [
        Entry
     || {_, #stream{place = blocked, entries = Entries}} <- lists:sort(maps:to_list(Streams)),
        {_, Entry} <- queue:to_list(Entries)
    ].

%%====================================================================
%% Internal functions
%%====================================================================

forget(StreamId, #queue{streams = Streams} = Q) ->
    Q#queue{streams = maps:remove(StreamId, Streams)}.

first_entry(Number, Entry, Urgency) ->
    #stream{entries = queue:from_list([{Number, Entry}]), urgency = Urgency, place = Number}.

move(StreamId, S, S1, Q) ->
    schedule(StreamId, S1, unschedule(StreamId, S, Q)).

%% S1 takes the place of S. Only a change of first entry matters to the
%% schedule.
replace(StreamId, S, S1, #queue{streams = Streams} = Q) ->
    case has_data(S) =:= has_data(S1) of
        true -> Q#queue{streams = Streams#{StreamId := S1}};
        false -> move(StreamId, S, S1, Q)
    end.

schedule(StreamId, #stream{place = blocked} = S, #queue{streams = Streams} = Q) ->
    Q#queue{streams = Streams#{StreamId => S}};
schedule(StreamId, S, #queue{streams = Streams, schedule = Schedule, empty = Empty} = Q) ->
    Key = {S#stream.urgency, S#stream.place, StreamId},
    Q1 = Q#queue{
        streams = Streams#{StreamId => S}, schedule = gb_sets:add_element(Key, Schedule)
    },
    case has_data(S) of
        true -> Q1;
        false -> Q1#queue{empty = gb_sets:add_element(Key, Empty)}
    end.

unschedule(_StreamId, #stream{place = blocked}, Q) ->
    Q;
unschedule(StreamId, S, #queue{schedule = Schedule, empty = Empty} = Q) ->
    Key = {S#stream.urgency, S#stream.place, StreamId},
    Q1 = Q#queue{schedule = gb_sets:del_element(Key, Schedule)},
    case has_data(S) of
        true -> Q1;
        false -> Q1#queue{empty = gb_sets:del_element(Key, Empty)}
    end.

has_data(S) ->
    element(2, first_range(S)) > 0.

first_range(#stream{entries = Entries}) ->
    {_Number, {_, _, Offset, _, _, Size}} = queue:get(Entries),
    {Offset, Size}.

%% New data starts where the stream's data ends, and the rest of an entry
%% before all of it: both ends are tried first. Anything else would be a
%% caller's mistake, and still goes where its offset says.
insert(Item, Entries) ->
    Offset = offset(Item),
    case offset(queue:last(Entries)) =< Offset of
        true ->
            queue:in(Item, Entries);
        false ->
            case Offset =< offset(queue:get(Entries)) of
                true ->
                    queue:in_r(Item, Entries);
                false ->
                    {Before, After} = lists:splitwith(
                        fun(Other) -> offset(Other) =< Offset end, queue:to_list(Entries)
                    ),
                    queue:from_list(Before ++ [Item | After])
            end
    end.

offset({_Number, {stream_data, _, Offset, _, _, _}}) ->
    Offset.
