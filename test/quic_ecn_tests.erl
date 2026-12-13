%%% -*- erlang -*-
%%%
%%% ECN counts in a peer's ACK_ECN frames. quic sends no packet with an
%%% ECT codepoint, so the counts can never pass ECN validation (RFC 9000
%%% Section 13.4.2.1) and are ignored: an ACK_ECN acknowledges like an
%%% ACK, and its CE count is no congestion signal (RFC 9002 Section 7.1).
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_ecn_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(SIZE, 1200).

%%====================================================================
%% ECN counts are ignored
%%====================================================================

ecn_counts_are_ignored_test_() ->
    [
        {lists:flatten(io_lib:format("~p ~p", [Algorithm, ECN])), fun() ->
            S0 = state(Algorithm, [{initial, 0, -100}]),
            Plain = ack(initial, 0, undefined, S0),
            S1 = ack(initial, 0, ECN, S0),
            ?assertNot(quic_cc:in_recovery(S1#state.cc_state)),
            ?assertEqual(cwnd(Plain), cwnd(S1))
        end}
     || Algorithm <- [newreno, cubic, bbr],
        ECN <- [{0, 0, 1}, {0, 0, 1000}, {100, 50, 0}, {7, 0, 7}]
    ].

%% An ACK_ECN acknowledges its packets and grows the window as an ACK does.
ack_ecn_acknowledges_like_an_ack_test() ->
    S0 = state(newreno, [{initial, 0, -100}]),
    Cwnd = cwnd(S0),
    S1 = ack(initial, 0, {0, 0, 1}, S0),
    ?assert(cwnd(S1) > Cwnd),
    ?assertEqual([], sent(initial, S1)),
    ?assertEqual([0], sent(initial, S0)).

%% The ACK_ECN frame as it comes off the wire takes the same path.
decoded_ack_ecn_acknowledges_test() ->
    S0 = state(newreno, [{initial, 0, -100}]),
    {Frame, <<>>} = quic_frame:decode(<<16#03, 0, 0, 0, 0, 0, 0, 5>>),
    ?assertMatch({ack, [{0, 0}], 0, {0, 0, 5}}, Frame),
    S1 = quic_connection:process_frame(initial, Frame, S0),
    ?assertEqual(cwnd(ack(initial, 0, undefined, S0)), cwnd(S1)),
    ?assertEqual([], sent(initial, S1)).

%% A CE count does not keep a window cut whose losses prove spurious.
ce_does_not_keep_a_spurious_cut_test() ->
    S0 = state(newreno, [{initial, PN, -100} || PN <- lists:seq(0, 4)]),
    %% ACK of 4 declares 0 and 1 lost.
    S1 = ack(initial, 4, undefined, S0),
    S2 = ack(initial, 2, {0, 0, 1}, S1),
    Late = quic_connection:process_frame(initial, {ack, [{4, 4}], 0, undefined}, S2),
    ?assert(cwnd(Late) > cwnd(S2)).

%%====================================================================
%% ECN Integration with ACK Processing
%%====================================================================

%% Test ACK_ECN frame parsing returns ECN counts
ack_ecn_returns_counts_test() ->
    State = quic_ack:new(),

    %% ACK_ECN frame with ECT(0)=100, ECT(1)=50, CE=5
    AckFrame = {ack_ecn, 10, 0, 10, [], 100, 50, 5},
    {_NewState, _AckedPNs, ECN} = quic_ack:process_ack(State, AckFrame),

    ?assertEqual({ecn, 100, 50, 5}, ECN).

%% Test regular ACK frame doesn't return ECN
regular_ack_no_ecn_test() ->
    State = quic_ack:new(),
    AckFrame = {ack, 10, 0, 10, []},

    %% Regular ACK should return just 2-tuple
    Result = quic_ack:process_ack(State, AckFrame),
    ?assertMatch({_, _}, Result),
    ?assertEqual(2, tuple_size(Result)).

%%====================================================================
%% Helpers
%%====================================================================

%% Packets {Space, PN, SentOffsetMs} in flight under Algorithm, and one
%% more packet whose ACK never comes, so recovery does not end on an
%% empty flight.
state(Algorithm, Packets) ->
    state(Algorithm, Packets, #{}).

state(Algorithm, Packets, Opts) ->
    S0 = quic_connection_test_support:state_with_keys(client),
    Now = erlang:monotonic_time(millisecond),
    L = lists:foldl(
        fun({Space, PN, Offset}, Acc) ->
            quic_loss:on_packet_sent(Space, Acc, PN, ?SIZE, true, [ping], Now + Offset)
        end,
        quic_connection_test_support:loss_state(S0),
        Packets
    ),
    CC = lists:foldl(
        fun(_, Acc) -> quic_cc:on_packet_sent(Acc, ?SIZE) end,
        quic_cc:new(Algorithm, Opts),
        [extra | Packets]
    ),
    #state{hs = #hs{pn_initial = PNI, pn_handshake = PNH} = HS} = S0,
    S1 = S0#state{
        hs = HS#hs{pn_initial = PNI#pn_space{next_pn = 8}, pn_handshake = PNH#pn_space{next_pn = 8}}
    },
    quic_connection_test_support:state_set(
        quic_connection_test_support:state_set(S1, loss_state, L), cc_state, CC
    ).

ack(Space, PN, ECN, State) ->
    quic_connection:process_frame(Space, {ack, [{PN, 0}], 0, ECN}, State).

cwnd(#state{cc_state = CC}) -> quic_cc:cwnd(CC).

sent(Space, #state{loss_state = L}) ->
    lists:sort(maps:keys(quic_loss:sent_packets(Space, L))).
