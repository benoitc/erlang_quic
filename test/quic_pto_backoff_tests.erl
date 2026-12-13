%%% -*- erlang -*-
%%%
%%% RFC 9002 Section 6.2.1: each PTO expiration doubles the PTO, with no
%%% ceiling. The idle timeout bounds how long a loss streak can last.

-module(quic_pto_backoff_tests).

-include_lib("eunit/include/eunit.hrl").

%% A tracker with a settled RTT, so the PTO has a definite base.
settled(RttMs) ->
    quic_loss:update_rtt(quic_loss:new(), RttMs, 0).

%% The PTO after N consecutive expirations.
pto_after(State, N) ->
    quic_loss:get_pto(expired(State, N), handshake).

expired(State, N) ->
    lists:foldl(fun(_, S) -> quic_loss:on_pto_expired(S) end, State, lists:seq(1, N)).

series(State, Upto) ->
    [pto_after(State, N) || N <- lists:seq(1, Upto)].

backoff_doubles_test() ->
    State = settled(50),
    Base = quic_loss:get_pto(State, handshake),
    ?assertEqual([Base bsl N || N <- lists:seq(1, 8)], series(State, 8)).

long_streak_keeps_doubling_test() ->
    Base = quic_loss:get_pto(settled(50), handshake),
    ?assertEqual(Base bsl 20, pto_after(settled(50), 20)).

backoff_is_monotonic_test() ->
    Series = series(settled(2000), 12),
    ?assertEqual(lists:usort(Series), Series).

unexpired_pto_is_untouched_test() ->
    State = settled(50),
    ?assertEqual(0, quic_loss:pto_count(State)),
    ?assertEqual(quic_loss:base_pto(State), quic_loss:get_pto(State, app)).

%% Before the first sample the PTO runs off the default initial RTT.
doubles_without_an_rtt_sample_test() ->
    Base = quic_loss:get_pto(quic_loss:new(), handshake),
    ?assertEqual(Base bsl 20, pto_after(quic_loss:new(), 20)).

%% The three-PTO timers wait on the PTO without its backoff.
base_pto_ignores_backoff_test() ->
    State = settled(50),
    ?assertEqual(quic_loss:base_pto(State), quic_loss:base_pto(expired(State, 10))).

three_pto_timers_skip_backoff_test() ->
    L = expired(settled(50), 10),
    S = quic_connection_test_support:state_set(
        quic_connection_test_support:state_for_role(client), loss_state, L
    ),
    Three = 3 * quic_loss:base_pto(L),
    ?assertEqual(Three, quic_connection:early_keys_discard_delay(L)),
    ?assertEqual(Three, quic_connection:path_validation_timeout(S)),
    %% A new path's PTO from kInitialRtt (RFC 9000 Section 8.2.4).
    NewPath = 3 * quic_loss:initial_path_pto(L, 333),
    ?assertEqual(max(Three, NewPath), quic_connection:path_validation_deadline(S)).

%% A PTO past the longest runtime timer is armed for that long; the
%% deadline keeps the full PTO.
pto_past_the_longest_timer_is_armed_test() ->
    Delay = 1 bsl 40,
    Before = erlang:monotonic_time(millisecond),
    {Ref, ArmedAt} = quic_connection:start_pto_timer(Delay),
    Left = erlang:read_timer(Ref),
    _ = erlang:cancel_timer(Ref),
    ?assert(Left =< 16#FFFFFFFF),
    ?assert(ArmedAt >= Before + Delay).
