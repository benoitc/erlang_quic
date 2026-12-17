%%% -*- erlang -*-
%%%
%%% The cipher-context cache is keyed by an id worked out from the key, so
%%% the process dictionary holds no key. Working it out takes two hashes of
%%% the key, which every packet sealed or opened used to pay for twice. Keys
%%% installed with their ids pay for them once.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_aead_key_id_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

-define(IV, <<0:96>>).
-define(HASH, {quic_aead_ctx, key_id, 1}).

%%====================================================================
%% No hashing per packet
%%====================================================================

sealing_and_opening_hash_nothing_with_ids_test_() ->
    [
        {atom_to_list(Cipher), fun() -> hashes_nothing_with_ids(Cipher) end}
     || Cipher <- [aes_128_gcm, aes_256_gcm, chacha20_poly1305]
    ].

hashes_nothing_with_ids(Cipher) ->
    Keys = quic_aead_ctx:with_ids(keys(Cipher)),
    Hashes = hashes(fun() ->
        Packet = seal(Cipher, Keys),
        {ok, 7, _Header, <<"payload", _/binary>>} = open(Cipher, Keys, Packet)
    end),
    ?assertEqual(0, Hashes).

%% The fused paths, which need the crypto NIF, seal and open a run of
%% packets, and a single one, without hashing the key either.
fused_runs_hash_nothing_with_ids_test() ->
    case quic_crypto_nif:is_loaded() of
        false ->
            ok;
        true ->
            Keys = quic_aead_ctx:with_ids(keys(aes_128_gcm)),
            Hashes = hashes(fun() ->
                {ok, Packets} = quic_aead_ctx:protect_run(
                    aes_128_gcm,
                    quic_aead_ctx:aead_key(Keys),
                    ?IV,
                    quic_aead_ctx:hp_key(Keys),
                    0,
                    16#40,
                    <<1, 2, 3, 4>>,
                    [<<16#1f, 0:400>>, <<16#1f, 1:400>>]
                ),
                {ok, [{0, _, {raw, _}}, {1, _, {raw, _}}]} = quic_aead_ctx:open_run(
                    aes_128_gcm,
                    quic_aead_ctx:aead_key(Keys),
                    ?IV,
                    quic_aead_ctx:hp_key(Keys),
                    undefined,
                    0,
                    4,
                    Packets
                ),
                [First | _] = Packets,
                <<Header:5/binary, Payload/binary>> = First,
                {ok, 0, _, _} = quic_aead_ctx:open_packet(
                    aes_128_gcm,
                    quic_aead_ctx:aead_key(Keys),
                    ?IV,
                    quic_aead_ctx:hp_key(Keys),
                    undefined,
                    0,
                    Header,
                    Payload
                )
            end),
            ?assertEqual(0, Hashes)
    end.

%% Without ids the key is hashed for each use, as before.
keys_without_ids_are_hashed_for_each_use_test() ->
    Keys = keys(aes_128_gcm),
    Hashes = hashes(fun() ->
        Packet = seal(aes_128_gcm, Keys),
        {ok, 7, _Header, <<"payload", _/binary>>} = open(aes_128_gcm, Keys, Packet)
    end),
    ?assert(Hashes > 0).

%%====================================================================
%% The same packets
%%====================================================================

%% The id is a cache key, not an input: a packet is the same bytes whether
%% or not the keys carry ids, and each opens the other's.
ids_do_not_change_the_packet_test_() ->
    [
        {atom_to_list(Cipher), fun() -> same_packet(Cipher) end}
     || Cipher <- [aes_128_gcm, aes_256_gcm, chacha20_poly1305]
    ].

same_packet(Cipher) ->
    Plain = keys(Cipher),
    WithIds = quic_aead_ctx:with_ids(Plain),
    Packet = seal(Cipher, Plain),
    ?assertEqual(Packet, seal(Cipher, WithIds)),
    ?assertMatch({ok, 7, _, <<"payload", _/binary>>}, open(Cipher, WithIds, Packet)),
    ?assertMatch({ok, 7, _, <<"payload", _/binary>>}, open(Cipher, Plain, seal(Cipher, WithIds))).

with_ids_sets_the_ids_of_the_cache_test() ->
    #crypto_keys{key = Key, hp = HP} = Plain = keys(aes_128_gcm),
    ?assertEqual({undefined, undefined}, {Plain#crypto_keys.key_id, Plain#crypto_keys.hp_id}),
    WithIds = quic_aead_ctx:with_ids(Plain),
    ?assertEqual(quic_aead_ctx:key_id(Key), WithIds#crypto_keys.key_id),
    ?assertEqual(quic_aead_ctx:key_id(HP), WithIds#crypto_keys.hp_id),
    ?assertEqual(
        Plain#crypto_keys{key_id = WithIds#crypto_keys.key_id, hp_id = WithIds#crypto_keys.hp_id},
        WithIds
    ).

%%====================================================================
%% Installed keys carry them
%%====================================================================

%% A connection's 1-RTT keys are installed with their ids, on both sides,
%% and so are the keys a key update derives, which keep the header
%% protection id of the keys they replace.
installed_1rtt_keys_carry_their_ids_test_() ->
    {setup, fun live_pair/0, fun stop_pair/1, fun({_Srv, ClientPid, ServerPid}) ->
        fun() ->
            lists:foreach(
                fun(Pid) ->
                    {_Name, S} = sys:get_state(Pid),
                    {Client, Server} = quic_connection_test_support:state_get(S, app_keys),
                    [assert_ids(K) || K <- [Client, Server]],
                    Updated = quic_connection:initiate_key_update(S),
                    {UC, US} = quic_connection_test_support:state_get(Updated, app_keys),
                    [assert_ids(K) || K <- [UC, US]],
                    ?assertNotEqual(Client#crypto_keys.key_id, UC#crypto_keys.key_id),
                    ?assertEqual(Client#crypto_keys.hp_id, UC#crypto_keys.hp_id)
                end,
                [ClientPid, ServerPid]
            )
        end
    end}.

assert_ids(#crypto_keys{key = Key, hp = HP, key_id = KeyId, hp_id = HpId}) ->
    ?assertEqual(quic_aead_ctx:key_id(Key), KeyId),
    ?assertEqual(quic_aead_ctx:key_id(HP), HpId).

live_pair() ->
    {ok, Srv} = quic_test_echo_server:start(),
    {ok, Conn} = quic:connect(
        "127.0.0.1",
        maps:get(port, Srv),
        maps:merge(quic_test_echo_server:client_opts(), #{alpn => [<<"echo">>]}),
        self()
    ),
    receive
        {quic, Conn, {connected, _}} -> ok
    after 10000 -> error(connect_timeout)
    end,
    {ok, [ServerPid | _]} = quic:get_server_connections(maps:get(name, Srv)),
    {Srv, Conn, ServerPid}.

stop_pair({Srv, Conn, _ServerPid}) ->
    quic:close(Conn),
    quic_test_echo_server:stop(Srv).

%%====================================================================
%% Discarding
%%====================================================================

%% Keys used through their ids are dropped from the cache like any other.
discarding_keys_with_ids_drops_their_contexts_test() ->
    Keys = quic_aead_ctx:with_ids(keys(aes_128_gcm)),
    in_fresh_process(fun() ->
        _ = seal(aes_128_gcm, Keys),
        Before = cached_entries(),
        ?assert(Before =/= []),
        ok = quic_aead_ctx:discard({Keys, Keys}),
        ?assertEqual([], cached_entries())
    end).

%%====================================================================
%% Helpers
%%====================================================================

keys(Cipher) ->
    Len = key_len(Cipher),
    #crypto_keys{
        key = crypto:strong_rand_bytes(Len),
        iv = ?IV,
        hp = crypto:strong_rand_bytes(Len),
        cipher = Cipher
    }.

key_len(aes_128_gcm) -> 16;
key_len(_) -> 32.

seal(Cipher, #crypto_keys{iv = IV} = Keys) ->
    quic_aead:protect_short_packet(
        Cipher,
        quic_aead_ctx:aead_key(Keys),
        IV,
        quic_aead_ctx:hp_key(Keys),
        7,
        16#40,
        <<1, 2, 3, 4>>,
        <<"payload", 0:200>>
    ).

open(Cipher, #crypto_keys{iv = IV} = Keys, <<_:5/binary, Rest/binary>> = Packet) ->
    Header = binary:part(Packet, 0, 5),
    {ok, _KeyPhase, PNLen, TruncatedPN, UnprotectedHeader} =
        quic_aead:unprotect_short_header(
            Cipher, quic_aead_ctx:hp_key(Keys), Header, Rest, byte_size(Header)
        ),
    case
        quic_aead:decrypt_short_payload(
            Cipher,
            quic_aead_ctx:aead_key(Keys),
            IV,
            UnprotectedHeader,
            PNLen,
            TruncatedPN,
            Rest,
            undefined
        )
    of
        {ok, PN, Plain} -> {ok, PN, UnprotectedHeader, Plain};
        Other -> Other
    end.

%% Run Fun in a process of its own, so the cache it fills is its own, and
%% count the calls it makes to key_id/1.
hashes(Fun) ->
    1 = erlang:trace_pattern(?HASH, true, [local, call_count]),
    try
        in_fresh_process(Fun),
        {call_count, Count} = erlang:trace_info(?HASH, call_count),
        Count
    after
        erlang:trace_pattern(?HASH, false, [local, call_count])
    end.

in_fresh_process(Fun) ->
    Self = self(),
    Ref = make_ref(),
    {Pid, Mon} = spawn_monitor(fun() ->
        Result =
            try
                Fun(),
                ok
            catch
                Class:Reason:Stack -> {Class, Reason, Stack}
            end,
        Self ! {Ref, Result}
    end),
    receive
        {Ref, ok} ->
            erlang:demonitor(Mon, [flush]),
            ok;
        {Ref, Failure} ->
            erlang:demonitor(Mon, [flush]),
            erlang:error({in_process_failed, Failure});
        {'DOWN', Mon, process, Pid, Reason} ->
            erlang:error({in_process_down, Reason})
    after 10000 ->
        erlang:error(in_process_timeout)
    end.

%% The cipher contexts the calling process has cached, by either path.
cached_entries() ->
    [
        K
     || {K, _} <- erlang:get(),
        is_tuple(K),
        lists:member(element(1, K), [qc_enc, qc_dec, qc_hp, aead_ctx, hp_ctx])
    ].
