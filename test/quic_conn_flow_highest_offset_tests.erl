%%% -*- erlang -*-
%%%
%%% Connection flow control counts the largest offset received on each
%%% stream (RFC 9000 Section 4.1), so data received again or filling a
%%% gap consumes no credit. Data across streams past the connection's
%%% credit is a FLOW_CONTROL_ERROR.

-module(quic_conn_flow_highest_offset_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(STREAM, 0).
-define(STREAM_CREDIT, 1 bsl 30).

duplicate_at_the_connection_limit_test() ->
    S0 = server(1000, 1000),
    S = frame(0, 500, S0),
    ?assertEqual(undefined, S#state.close_reason),
    ?assertEqual(1000, S#state.data_received).

straddling_frame_counts_its_new_bytes_test() ->
    S = frame(900, 200, server(1000, 2000)),
    ?assertEqual(1100, S#state.data_received).

gap_filled_after_a_later_frame_test() ->
    S1 = frame(1500, 100, server(1000, 3000)),
    ?assertEqual(1600, S1#state.data_received),
    S = frame(1000, 500, S1),
    ?assertEqual(1600, S#state.data_received).

reset_after_a_gap_test() ->
    S1 = frame(1500, 100, server(1000, 3000)),
    S = quic_connection:process_frame(app, {reset_stream, ?STREAM, 0, 2000}, S1),
    ?assertEqual(2000, S#state.data_received).

%%====================================================================
%% The connection limit across streams (RFC 9000 Section 4.1)
%%====================================================================

%% Stream 0 takes part of the connection's credit, then stream 4 one byte
%% more than what is left, or exactly what is left. The credit left is
%% read after stream 0's frame, since that frame may grant more.
past_the_connection_limit_test_() ->
    [
        {atom_to_list(Path), fun() ->
            S1 = frames([{0, 600}], two_streams(Path)),
            Room = S1#state.max_data_local - S1#state.data_received,
            ?assert(Room < ?STREAM_CREDIT),
            Over = frames([{4, Room + 1}], S1),
            ?assertMatch({transport, ?QUIC_FLOW_CONTROL_ERROR, _}, Over#state.close_reason),
            At = frames([{4, Room}], S1),
            ?assertEqual(undefined, At#state.close_reason),
            ?assertEqual(S1#state.max_data_local, At#state.data_received)
        end}
     || Path <- [in_order, general]
    ].

frames(Frames, S) ->
    lists:foldl(
        fun({Sid, Size}, Acc) ->
            quic_connection:process_frame(
                app, {stream, Sid, 0, binary:copy(<<0>>, Size), false}, Acc
            )
        end,
        S,
        Frames
    ).

%% Streams 0 and 4 with ?STREAM_CREDIT bytes of credit each and 4000 for the
%% connection. A small receive window lets stream 0's in-order frame take
%% the lean in-order path; the default one sends it down the general path.
two_streams(Path) ->
    S0 = quic_connection_test_support:recv_stream_state(?STREAM, 0, ?STREAM_CREDIT, 4000),
    S = quic_connection_test_support:add_recv_stream(S0, 4, ?STREAM_CREDIT),
    #state{cfg = Cfg} =
        S1 = quic_connection_test_support:with_keys_and_socket(S#state{
            max_streams_bidi_local = 100,
            max_streams_uni_local = 100,
            transport_params = #{}
        }),
    case Path of
        in_order -> S1#state{cfg = Cfg#conn_cfg{fc_max_receive_window = 4000}};
        general -> S1
    end.

frame(Offset, Size, S) ->
    quic_connection:process_frame(
        app, {stream, ?STREAM, Offset, binary:copy(<<0>>, Size), false}, S
    ).

%% Bytes 0..Received delivered, connection limit at ConnLimit.
server(Received, ConnLimit) ->
    S = quic_connection_test_support:recv_stream_state(
        ?STREAM, Received, 100000, ConnLimit - Received
    ),
    quic_connection_test_support:with_keys_and_socket(S#state{
        max_streams_bidi_local = 100,
        max_streams_uni_local = 100,
        transport_params = #{}
    }).
