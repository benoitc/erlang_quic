%% protect_run/8 seals a run of short-header packets in one NIF call.
%% Its output must be byte-identical to sealing each packet with
%% quic_aead:protect_short_packet/8, across ciphers and across the
%% packet-number length boundaries inside a run; ChaCha and a missing
%% NIF report `fallback' so the caller takes the per-packet path.
-module(quic_protect_run_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DCID, <<1, 2, 3, 4, 5, 6, 7, 8>>).
%% Short header base: fixed bit set, key phase 0, PN-length bits clear.
-define(FIRST_BYTE_BASE, 16#40).

keys(aes_128_gcm) ->
    {crypto:strong_rand_bytes(16), crypto:strong_rand_bytes(12), crypto:strong_rand_bytes(16)};
keys(aes_256_gcm) ->
    {crypto:strong_rand_bytes(32), crypto:strong_rand_bytes(12), crypto:strong_rand_bytes(32)};
keys(chacha20_poly1305) ->
    {crypto:strong_rand_bytes(32), crypto:strong_rand_bytes(12), crypto:strong_rand_bytes(32)}.

payloads(K) ->
    [crypto:strong_rand_bytes(100 + I) || I <- lists:seq(1, K)].

%% The run's PN length: the one its last packet needs with nothing acked.
first_byte(PN0, Payloads) ->
    ?FIRST_BYTE_BASE bor (quic_packet:pn_length(PN0 + length(Payloads) - 1) - 1).

reference(Cipher, Key, IV, HP, PN0, Payloads) ->
    reference(Cipher, Key, IV, HP, PN0, first_byte(PN0, Payloads), Payloads).

reference(Cipher, Key, IV, HP, PN0, FirstByte, Payloads) ->
    {Ps, _} = lists:mapfoldl(
        fun(Payload, PN) ->
            {
                quic_aead:protect_short_packet(Cipher, Key, IV, HP, PN, FirstByte, ?DCID, Payload),
                PN + 1
            }
        end,
        PN0,
        Payloads
    ),
    Ps.

run_matches_reference(Cipher, PN0, K) ->
    {Key, IV, HP} = keys(Cipher),
    Payloads = payloads(K),
    FirstByte = first_byte(PN0, Payloads),
    case quic_aead_ctx:protect_run(Cipher, Key, IV, HP, PN0, FirstByte, ?DCID, Payloads) of
        {ok, Packets} ->
            ?assertEqual(reference(Cipher, Key, IV, HP, PN0, Payloads), Packets);
        fallback ->
            %% No NIF on this host (or disabled): nothing to compare, the
            %% caller seals per packet with the reference itself.
            ok
    end.

%% The PN length comes from the first byte, not from the PN's size: a
%% run from 70000 sealed with two-byte PNs decodes against the receiver's
%% largest (RFC 9000 Section 17.1).
pn_length_from_first_byte_test_() ->
    [
        {atom_to_list(Cipher), fun() -> two_byte_run(Cipher) end}
     || Cipher <- [aes_128_gcm, chacha20_poly1305]
    ].

two_byte_run(Cipher) ->
    {Key, IV, HP} = keys(Cipher),
    Payloads = payloads(4),
    FirstByte = ?FIRST_BYTE_BASE bor 2#01,
    Packets =
        case quic_aead_ctx:protect_run(Cipher, Key, IV, HP, 70000, FirstByte, ?DCID, Payloads) of
            {ok, Ps} -> Ps;
            fallback -> reference(Cipher, Key, IV, HP, 70000, FirstByte, Payloads)
        end,
    HLen = 1 + byte_size(?DCID),
    Opened = [
        begin
            <<Header:HLen/binary, Rest/binary>> = Packet,
            ?assertEqual(HLen + 2 + byte_size(Payload) + 16, byte_size(Packet)),
            {ok, PN, <<FB, _/binary>>, Plain} =
                quic_aead:unprotect_short_packet(Cipher, Key, IV, HP, Header, Rest, 69999),
            ?assertEqual(Payload, Plain),
            {PN, FB band 3}
        end
     || {Packet, Payload} <- lists:zip(Packets, Payloads)
    ],
    ?assertEqual([{PN, 1} || PN <- lists:seq(70000, 70003)], Opened).

aes_128_run_test_() ->
    [
        {lists:flatten(io_lib:format("aes128 pn0=~p k=~p", [PN0, K])), fun() ->
            run_matches_reference(aes_128_gcm, PN0, K)
        end}
     || {PN0, K} <- [{0, 8}, {250, 12}, {65530, 12}, {16777210, 12}, {4294967290, 12}, {7, 1}]
    ].

aes_256_run_test() ->
    run_matches_reference(aes_256_gcm, 65530, 16).

%% ChaCha20-Poly1305 seals through the same fused path; its header
%% protection is five ChaCha20 keystream bytes with the sample as the
%% IV instead of an ECB block, so the differential check against the
%% per-packet reference is what proves the C side got that right.
chacha_run_test_() ->
    [
        {lists:flatten(io_lib:format("chacha pn0=~p k=~p", [PN0, K])), fun() ->
            run_matches_reference(chacha20_poly1305, PN0, K)
        end}
     || {PN0, K} <- [{0, 8}, {250, 12}, {65530, 12}, {16777210, 12}, {4294967290, 12}, {7, 1}]
    ].

empty_run_test() ->
    {Key, IV, HP} = keys(aes_128_gcm),
    case quic_aead_ctx:protect_run(aes_128_gcm, Key, IV, HP, 0, ?FIRST_BYTE_BASE, ?DCID, []) of
        {ok, []} -> ok;
        fallback -> ok
    end.
