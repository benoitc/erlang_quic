%%% -*- erlang -*-
%%%
%%% Received packets that fail authentication are counted over the
%%% connection; past the AEAD's integrity limit it closes with
%%% AEAD_LIMIT_REACHED (RFC 9001 Section 6.6).

-module(quic_integrity_limit_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

failed_packets_are_counted_test() ->
    S = quic_connection:handle_packet_loop(forged(state()), state()),
    ?assertEqual(1, S#state.auth_failures),
    ?assertEqual(undefined, S#state.close_reason).

%% Before the 1-RTT keys exist a packet that fails to decrypt is dropped
%% too (RFC 9000 Section 12.2) and counted across all keys.
failed_packet_before_app_keys_is_counted_test() ->
    lists:foreach(
        fun(S0) ->
            S = quic_connection:handle_packet_loop(forged_initial(), S0),
            ?assertEqual(1, S#state.auth_failures),
            ?assertEqual(undefined, S#state.close_reason)
        end,
        [handshaking(), without_handshake_keys(handshaking())]
    ).

past_the_limit_closes_test() ->
    S0 = (state())#state{auth_failures = 1 bsl 52},
    S = quic_connection:handle_packet_loop(forged(S0), S0),
    ?assertMatch({transport, ?QUIC_AEAD_LIMIT_REACHED, _}, S#state.close_reason).

limit_per_aead_test() ->
    ?assertEqual(1 bsl 52, quic_connection:integrity_limit(with_cipher(aes_128_gcm))),
    ?assertEqual(1 bsl 52, quic_connection:integrity_limit(with_cipher(aes_256_gcm))),
    ?assertEqual(1 bsl 36, quic_connection:integrity_limit(with_cipher(chacha20_poly1305))),
    ?assertError(function_clause, quic_connection:integrity_limit(with_cipher(aes_128_ccm))).

limit_before_app_keys_test() ->
    #state{hs = #hs{handshake_keys = {K, _}} = HS} = S = handshaking(),
    ChaCha = K#crypto_keys{cipher = chacha20_poly1305},
    ?assertEqual(
        1 bsl 36,
        quic_connection:integrity_limit(S#state{hs = HS#hs{handshake_keys = {ChaCha, ChaCha}}})
    ),
    ?assertEqual(1 bsl 52, quic_connection:integrity_limit(without_handshake_keys(S))).

with_cipher(Cipher) ->
    #state{app_keys = {K, _}} = S = state(),
    S#state{app_keys = {K#crypto_keys{cipher = Cipher}, K#crypto_keys{cipher = Cipher}}}.

state() ->
    S0 = quic_connection_test_support:state_sending(
        quic_connection_test_support:state_with_pn_app(
            quic_connection_test_support:state_with_keys(server), 10
        )
    ),
    S0#state{hs = (S0#state.hs)#hs{tls_state = handshake_complete}}.

handshaking() ->
    S = quic_connection_test_support:state_sending(
        quic_connection_test_support:state_with_keys(server)
    ),
    S#state{app_keys = undefined}.

without_handshake_keys(#state{hs = HS} = S) ->
    S#state{hs = HS#hs{handshake_keys = undefined}}.

forged(#state{cfg = #conn_cfg{scid = SCID}}) ->
    <<16#40, SCID/binary, (binary:copy(<<7>>, 40))/binary>>.

forged_initial() ->
    Junk = binary:copy(<<7>>, 40),
    <<16#C0, ?QUIC_VERSION_1:32, 8, "own-cid0", 8, "peer-cid", 0,
        (quic_varint:encode(byte_size(Junk)))/binary, Junk/binary>>.
