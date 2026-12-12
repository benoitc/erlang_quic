%%% -*- erlang -*-
%%%
%%% Stream fragmentation (RFC 9000 §21.7): out-of-order stream data is
%%% bounded by the memory it takes, not only by its byte count. A peer
%%% sending one byte in every other position would otherwise hold a
%%% reassembly entry many times its size for each byte, and a small
%%% fragment would keep the whole packet it was decoded from.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_stream_fragment_memory_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(SID, 0).
-define(MAX_RECV_BUFFER_BYTES, 33554432).

many_one_byte_fragments_stay_within_the_buffer_cap_test_() ->
    {timeout, 120, fun() ->
        S0 = recv_state(1 bsl 30),
        {S, Peak} = one_byte_fragments(S0, 0, ?MAX_RECV_BUFFER_BYTES div 64),
        ?assertMatch(
            {transport, ?QUIC_FLOW_CONTROL_ERROR, _},
            quic_connection_test_support:close_reason(S)
        ),
        ?assert(erts_debug:size(Peak) * erlang:system_info(wordsize) =< ?MAX_RECV_BUFFER_BYTES)
    end}.

longer_chunks_at_buffered_offsets_stay_within_the_buffer_cap_test() ->
    S0 = recv_state(1 bsl 20),
    S1 = lists:foldl(
        fun(Off, S) -> quic_connection:process_stream_data(?SID, Off, <<Off:8>>, false, S) end,
        S0,
        lists:seq(1, 600)
    ),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S1)),
    {S, Peak} = longer_chunks(S1, 1, 600, binary:copy(<<0>>, 65536)),
    ?assertMatch(
        {transport, ?QUIC_FLOW_CONTROL_ERROR, _},
        quic_connection_test_support:close_reason(S)
    ),
    Held = lists:sum([byte_size(V) || V <- gb_trees:values(Peak)]),
    ?assert(Held =< ?MAX_RECV_BUFFER_BYTES).

a_longer_chunk_at_a_buffered_offset_is_counted_test() ->
    S0 = recv_state(1 bsl 20),
    S1 = quic_connection:process_stream_data(?SID, 10, <<1>>, false, S0),
    S = quic_connection:process_stream_data(?SID, 10, binary:copy(<<2>>, 1000), false, S1),
    ?assertEqual(undefined, quic_connection_test_support:close_reason(S)),
    ?assertEqual(1000, byte_size(gb_trees:get(10, recv_buffer(S)))),
    ?assertEqual(1000 + 64, S#state.recv_buffer_bytes).

a_small_fragment_does_not_keep_its_packet_test() ->
    S0 = recv_state(1 bsl 20),
    Packet = crypto:strong_rand_bytes(1200),
    Fragment = binary:part(Packet, 100, 65),
    S = quic_connection:process_stream_data(?SID, 10, Fragment, false, S0),
    {value, Stored} = gb_trees:lookup(10, recv_buffer(S)),
    ?assertEqual(Fragment, Stored),
    ?assertEqual(65, binary:referenced_byte_size(Stored)).

a_large_fragment_is_kept_as_received_test() ->
    S0 = recv_state(1 bsl 20),
    Packet = crypto:strong_rand_bytes(1200),
    Fragment = binary:part(Packet, 50, 1100),
    S = quic_connection:process_stream_data(?SID, 10, Fragment, false, S0),
    {value, Stored} = gb_trees:lookup(10, recv_buffer(S)),
    ?assertEqual(1200, binary:referenced_byte_size(Stored)).

recv_state(Credit) ->
    quic_connection_test_support:with_keys_and_socket(
        quic_connection_test_support:recv_stream_state(?SID, 0, Credit, Credit)
    ).

one_byte_fragments(S, N, Max) when N >= Max ->
    {S, recv_buffer(S)};
one_byte_fragments(S0, N, Max) ->
    S = quic_connection:process_stream_data(?SID, 1 + 2 * N, <<N>>, false, S0),
    case quic_connection_test_support:close_reason(S) of
        undefined -> one_byte_fragments(S, N + 1, Max);
        _ -> {S, recv_buffer(S0)}
    end.

longer_chunks(S, Off, Max, _Data) when Off > Max ->
    {S, recv_buffer(S)};
longer_chunks(S0, Off, Max, Data) ->
    S = quic_connection:process_stream_data(?SID, Off, Data, false, S0),
    case quic_connection_test_support:close_reason(S) of
        undefined -> longer_chunks(S, Off + 1, Max, Data);
        _ -> {S, recv_buffer(S0)}
    end.

recv_buffer(#state{streams = #{?SID := #stream_state{recv_buffer = Buffer}}}) ->
    Buffer.
