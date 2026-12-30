%%% -*- erlang -*-
%%%
%%% Keys are not used past the AEAD's confidentiality limit: a key update
%%% comes first, and when the peer does not confirm it the connection
%%% closes with AEAD_LIMIT_REACHED (RFC 9001 Section 6.6).

-module(quic_confidentiality_limit_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(LIMIT, 16#800000).

updates_before_the_limit_test() ->
    S0 = with_count(?LIMIT div 2, idle, aes_128_gcm),
    ?assertEqual(idle, update_state(seal(1, S0))),
    %% A run of packets is counted once it is sealed.
    S1 = seal(256, with_count(?LIMIT - 256, idle, aes_128_gcm)),
    ?assertEqual({initiated, 0}, {update_state(S1), count(S1)}),
    {Early, _} = first_update(?LIMIT div 2),
    ?assert(Early < ?LIMIT - 256).

unconfirmed_update_closes_before_the_limit_test_() ->
    [
        {atom_to_list(Update), fun() -> closes_before_the_limit(Update) end}
     || Update <- [initiated, responding]
    ].

closes_before_the_limit(Update) ->
    S = seal_until_told(with_count(?LIMIT - 16#48000, Update, aes_128_gcm)),
    ?assert(count(S) < ?LIMIT),
    {next_state, draining, Closed} = quic_connection:connected(cast, aead_limit, S),
    ?assertMatch({transport, ?QUIC_AEAD_LIMIT_REACHED, _}, Closed#state.close_reason),
    ?assert(count(Closed) < ?LIMIT).

%% The peer confirmed the update before the close was handled.
a_confirmed_update_does_not_close_test() ->
    S = seal_until_told(with_count(?LIMIT - 16#48000, initiated, aes_128_gcm)),
    KS = S#state.key_state,
    Confirmed = S#state{key_state = KS#key_update_state{update_state = idle}},
    ?assertMatch({keep_state, _}, quic_connection:connected(cast, aead_limit, Confirmed)),
    %% The next packet updates.
    ?assertEqual(initiated, update_state(seal(1, Confirmed))).

chacha20_has_no_limit_to_reach_test() ->
    S = seal_until_told(with_count(?LIMIT - 16#48000, initiated, chacha20_poly1305)),
    ?assertMatch({keep_state, _}, quic_connection:connected(cast, aead_limit, S)).

%% Packets sent to a path of their own use the same keys.
path_packets_count_test() ->
    #state{hs = Hs} = S = with_count(10, idle, aes_128_gcm),
    S0 = S#state{hs = Hs#hs{address_validated = true}},
    Addr = {{127, 0, 0, 1}, 9},
    S1 = quic_connection:send_path_frames(
        Addr, undefined, <<"peer-cid">>, [{path_response, <<1:64>>}], S0
    ),
    ?assertEqual(11, count(S1)),
    S2 = quic_connection:send_path_challenge(Addr, <<2:64>>, <<"peer-cid">>, S1),
    ?assertEqual(12, count(S2)).

%% RFC 9001 Section 6.1: no key update before the handshake is confirmed,
%% so without that the limit closes.
unconfirmed_handshake_closes_test() ->
    S0 = (with_count(?LIMIT - 16#78000, idle, aes_128_gcm))#state{loss_state = quic_loss:new()},
    S1 = seal(64, S0),
    ?assertEqual(idle, update_state(S1)),
    S2 = seal_until_told(S1),
    ?assert(count(S2) < ?LIMIT),
    ?assertMatch({next_state, draining, _}, quic_connection:connected(cast, aead_limit, S2)).

%%====================================================================
%% Helpers
%%====================================================================

seal(N, State) -> quic_connection:maybe_force_key_update(State, N).

seal_until_told(State) ->
    S = seal(64, State),
    receive
        {'$gen_cast', aead_limit} -> S
    after 0 -> seal_until_told(S)
    end.

first_update(Count) ->
    S = seal(4096, with_count(Count, idle, aes_128_gcm)),
    case update_state(S) of
        initiated -> {Count, S};
        idle -> first_update(Count + 4096)
    end.

count(#state{key_state = KS}) -> KS#key_update_state.send_count.
update_state(#state{key_state = KS}) -> KS#key_update_state.update_state.

with_count(Count, Update, Cipher) ->
    S = quic_connection_test_support:state_sending(
        quic_connection_test_support:after_own_key_update(100)
    ),
    #state{key_state = #key_update_state{current_keys = {C, Srv}} = KS} = S,
    S#state{
        loss_state = quic_loss:on_handshake_confirmed(quic_loss:new()),
        key_state = KS#key_update_state{
            send_count = Count,
            update_state = Update,
            current_keys = {C#crypto_keys{cipher = Cipher}, Srv#crypto_keys{cipher = Cipher}}
        }
    }.
