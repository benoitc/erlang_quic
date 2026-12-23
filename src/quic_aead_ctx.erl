%%% -*- erlang -*-
%%%
%%% AEAD dispatch: NIF-accelerated contexts with OTP crypto fallback.
%%%
%%% QUIC seals/opens every packet as its own AEAD unit, and the OTP
%%% one-shot API re-runs the key schedule on each call. When the
%%% optional quic_crypto_nif is loaded, this module keeps an
%%% EVP context per {direction, cipher, key} in the calling process's
%%% dictionary (contexts are single-process; connection processes are
%%% the only callers) so the key schedule runs once per key. Without
%%% the NIF every function degrades to crypto:crypto_one_time_aead /
%%% crypto:crypto_one_time with identical semantics.

-module(quic_aead_ctx).

-export([
    aead_encrypt/5,
    aead_decrypt/5,
    hp_block/3,
    protect_run/8,
    open_packet/8,
    open_run/8,
    key_id/1,
    aead_key/1,
    hp_key/1,
    with_ids/1,
    discard/1,
    discard_aead/1
]).

-include("quic.hrl").

-define(TAG_LEN, 16).
%% Current and previous key phase, encrypt and decrypt, plus the two
%% header-protection contexts, which do not rotate on a key update.
-define(MAX_CACHED_CTX, 6).

%% A key as the functions below take it: the bytes alone, or the bytes
%% with the id the context cache is keyed by (key_id/1), when the caller
%% worked it out once, at the time the key was installed, instead of
%% leaving it to every packet.
-type key_id() :: {non_neg_integer(), non_neg_integer()}.
-type key() :: binary() | {binary(), key_id() | undefined}.
-export_type([key/0, key_id/0]).

%% @doc Seal: returns Ciphertext||Tag.
-spec aead_encrypt(atom(), key(), binary(), binary(), binary()) -> binary().
aead_encrypt(Cipher, Key, Nonce, Plaintext, AAD) ->
    case nif_enabled() of
        true ->
            case ctx(qc_enc, Cipher, Key) of
                {ok, Ctx} ->
                    case quic_crypto_nif:seal(Ctx, Nonce, AAD, Plaintext) of
                        Out when is_binary(Out) -> Out;
                        {error, _} -> fallback_encrypt(Cipher, Key, Nonce, Plaintext, AAD)
                    end;
                error ->
                    fallback_encrypt(Cipher, Key, Nonce, Plaintext, AAD)
            end;
        false ->
            fallback_encrypt(Cipher, Key, Nonce, Plaintext, AAD)
    end.

%% @doc Open: takes Ciphertext||Tag; returns Plaintext | error. The
%% whole thing is passed in so the length check lives in one place:
%% both the NIF and the OTP path need the tag split off, and neither
%% may be handed input too short to hold one.
-spec aead_decrypt(atom(), key(), binary(), binary(), binary()) ->
    binary() | error.
aead_decrypt(_Cipher, _Key, _Nonce, CiphertextWithTag, _AAD) when
    byte_size(CiphertextWithTag) < ?TAG_LEN
->
    error;
aead_decrypt(Cipher, Key, Nonce, CiphertextWithTag, AAD) ->
    case nif_enabled() of
        true ->
            CipherLen = byte_size(CiphertextWithTag) - ?TAG_LEN,
            <<Ciphertext:CipherLen/binary, Tag:?TAG_LEN/binary>> = CiphertextWithTag,
            case ctx(qc_dec, Cipher, Key) of
                {ok, Ctx} ->
                    case quic_crypto_nif:open(Ctx, Nonce, AAD, Ciphertext, Tag) of
                        Out when is_binary(Out) -> Out;
                        error -> error;
                        {error, _} -> fallback_decrypt(Cipher, Key, Nonce, CiphertextWithTag, AAD)
                    end;
                error ->
                    fallback_decrypt(Cipher, Key, Nonce, CiphertextWithTag, AAD)
            end;
        false ->
            fallback_decrypt(Cipher, Key, Nonce, CiphertextWithTag, AAD)
    end.

%% @doc One ECB block for AES header protection (mask source).
-spec hp_block(aes_128_ecb | aes_256_ecb, key(), binary()) -> binary().
hp_block(Cipher, Key, Sample) ->
    case nif_enabled() of
        true ->
            case hp_ctx(Cipher, Key) of
                {ok, Ctx} ->
                    case quic_crypto_nif:hp_block(Ctx, Sample) of
                        Out when is_binary(Out) -> Out;
                        {error, _} -> quic_aead:ecb_mask(Cipher, Key, Sample)
                    end;
                error ->
                    quic_aead:ecb_mask(Cipher, Key, Sample)
            end;
        false ->
            quic_aead:ecb_mask(Cipher, Key, Sample)
    end.

%% @doc Seal a run of short-header packets with consecutive PNs in one
%% NIF call (header build + nonce + AEAD + header protection fused).
%% FirstByte's PN-length bits apply to every packet of the run.
%% Returns `{ok, [WirePacket]}' or `fallback' when the NIF is not
%% loaded, the cipher is ChaCha (its HP is not ECB) or the NIF rejects
%% the input - callers then take the per-packet path.
-spec protect_run(
    atom(),
    key(),
    binary(),
    key(),
    non_neg_integer(),
    byte(),
    binary(),
    [iodata()]
) -> {ok, [binary()]} | fallback.
protect_run(Cipher, Key, IV, HP, PN0, FirstByte, DCID, Payloads) ->
    case nif_enabled() of
        true ->
            case {ctx(qc_enc, Cipher, Key), hp_ctx(hp_cipher(Cipher), HP)} of
                {{ok, AeadCtx}, {ok, HpCtx}} ->
                    case
                        quic_crypto_nif:protect_run(
                            AeadCtx,
                            HpCtx,
                            IV,
                            PN0,
                            FirstByte,
                            (FirstByte band 3) + 1,
                            DCID,
                            Payloads
                        )
                    of
                        Packets when is_list(Packets) -> {ok, Packets};
                        {error, _} -> fallback
                    end;
                _ ->
                    fallback
            end;
        false ->
            fallback
    end.

%% Header-protection cipher for an AEAD: AES-ECB for the GCM suites,
%% ChaCha20 (sample as IV, five keystream bytes) for ChaCha20-Poly1305.
hp_cipher(aes_128_gcm) -> aes_128_ecb;
hp_cipher(aes_256_gcm) -> aes_256_ecb;
hp_cipher(chacha20_poly1305) -> chacha20.

%% @doc Fused short-header receive: header unprotection, PN
%% reconstruction and AEAD open in one NIF call. Returns
%% `{ok, PN, UnprotectedFirstByte, Plaintext}', `error' on
%% authentication failure, or `fallback' (NIF missing, ChaCha, or the
%% packet's key phase differs from ExpectedPhase - the caller then
%% runs the generic path with key selection).
-spec open_packet(
    atom(),
    key(),
    binary(),
    key(),
    non_neg_integer() | undefined,
    0 | 1,
    binary(),
    binary()
) -> {ok, non_neg_integer(), byte(), binary()} | error | fallback.
open_packet(Cipher, Key, IV, HP, LargestRecv, ExpectedPhase, Header, EncPayload) ->
    with_open_ctx(Cipher, Key, HP, LargestRecv, fun(DecCtx, HpCtx, Largest) ->
        case
            quic_crypto_nif:open_packet(
                DecCtx, HpCtx, IV, Largest, ExpectedPhase, Header, EncPayload
            )
        of
            {PN, FirstByte, Plain} -> {ok, PN, FirstByte, Plain};
            error -> error;
            key_phase -> fallback;
            {error, _} -> fallback
        end
    end).

%% @doc Batched open_packet over a train of short-header datagrams
%% (FirstByte + DCID + PN + ciphertext + tag each). Returns the opened
%% prefix; a shorter list than Datagrams means the remainder must be
%% run through the generic per-packet path. `fallback' when the NIF is
%% unavailable or the cipher is ChaCha.
-spec open_run(
    atom(),
    key(),
    binary(),
    key(),
    non_neg_integer() | undefined,
    0 | 1,
    non_neg_integer(),
    [binary()]
) -> {ok, [{non_neg_integer(), byte(), [term()] | {raw, binary()}}]} | fallback.
open_run(Cipher, Key, IV, HP, LargestRecv, ExpectedPhase, DcidLen, Datagrams) ->
    with_open_ctx(Cipher, Key, HP, LargestRecv, fun(DecCtx, HpCtx, Largest) ->
        case
            quic_crypto_nif:open_run(
                DecCtx, HpCtx, IV, Largest, ExpectedPhase, DcidLen, Datagrams
            )
        of
            {ok, _Results} = Ok -> Ok;
            {error, _} -> fallback
        end
    end).

%% Run Fun with the decrypt and header-protection contexts and the
%% largest-received PN in NIF form (-1 for none); `fallback' without
%% the NIF.
with_open_ctx(Cipher, Key, HP, LargestRecv, Fun) ->
    case nif_enabled() of
        true ->
            Largest =
                case LargestRecv of
                    undefined -> -1;
                    _ -> LargestRecv
                end,
            case {ctx(qc_dec, Cipher, Key), hp_ctx(hp_cipher(Cipher), HP)} of
                {{ok, DecCtx}, {ok, HpCtx}} -> Fun(DecCtx, HpCtx, Largest);
                _ -> fallback
            end;
        false ->
            fallback
    end.

%% @doc Drop the cached contexts of keys that are being discarded, so
%% the key schedules go with the keys (RFC 9001 Section 4.9). Takes
%% either the two key records of a discarded packet-number space, one
%% key record (0-RTT holds a single pair of directions in one record
%% set), or undefined. Erases both the NIF-path entries and, through
%% quic_aead:forget_ctx/4, the OTP-path cipher contexts the default
%% implementation caches; see quic_aead:aead_ctx/3 and ecb_ctx/2.
-spec discard(
    [{#crypto_keys{}, #crypto_keys{}} | #crypto_keys{}]
    | {#crypto_keys{}, #crypto_keys{}}
    | #crypto_keys{}
    | undefined
) -> ok.
discard({#crypto_keys{} = K1, #crypto_keys{} = K2}) ->
    discard([K1, K2]);
discard(#crypto_keys{} = Key) ->
    discard([Key]);
discard(undefined) ->
    ok;
discard(Keys) when is_list(Keys) ->
    Gone = lists:append([
        [{qc_enc, C, key_id(Key)}, {qc_dec, C, key_id(Key)}, {qc_hp, hp_cipher(C), key_id(HP)}]
     || #crypto_keys{cipher = C, key = Key, hp = HP} <- Keys
    ]),
    erase_ctx_entries(Gone),
    lists:foreach(
        fun(#crypto_keys{cipher = C, key = Key, hp = HP}) ->
            quic_aead:forget_ctx(C, Key, hp_cipher(C), HP)
        end,
        Keys
    ),
    ok.

%% @doc Drop the AEAD contexts of keys whose header-protection context
%% must survive: on a key update the new keys keep the same HP key
%% (RFC 9001 Sections 5.4 and 6.1), so dropping it would evict the
%% context the live keys use on every packet. Only the AEAD contexts
%% and cache entries of the retired keys go.
-spec discard_aead(
    [{#crypto_keys{}, #crypto_keys{}} | #crypto_keys{}]
    | {#crypto_keys{}, #crypto_keys{}}
    | #crypto_keys{}
    | undefined
) -> ok.
discard_aead({K1, K2}) ->
    discard_aead([K1, K2]);
discard_aead(undefined) ->
    ok;
discard_aead(Keys) when is_list(Keys) ->
    Gone = lists:append([
        [{qc_enc, C, key_id(Key)}, {qc_dec, C, key_id(Key)}]
     || #crypto_keys{cipher = C, key = Key} <- Keys
    ]),
    erase_ctx_entries(Gone),
    lists:foreach(
        fun(#crypto_keys{cipher = C, key = Key}) ->
            quic_aead:forget_aead_ctx(C, Key)
        end,
        Keys
    ),
    ok.

%% Remove process-dictionary entries and their live-cache registrations.
erase_ctx_entries(Gone) ->
    lists:foreach(fun erlang:erase/1, Gone),
    case erlang:get(qc_ctx_live) of
        undefined -> ok;
        Live -> erlang:put(qc_ctx_live, Live -- Gone)
    end,
    ok.

%%====================================================================
%% Internal
%%====================================================================

%% Without the NIF, OTP crypto still reuses a cipher context where the
%% running release has one; quic_aead owns that so this cannot recurse.
fallback_encrypt(Cipher, Key, Nonce, Plaintext, AAD) ->
    quic_aead:otp_seal(Cipher, Key, Nonce, AAD, Plaintext).

fallback_decrypt(Cipher, Key, Nonce, CiphertextWithTag, AAD) ->
    quic_aead:otp_open(Cipher, Key, Nonce, AAD, CiphertextWithTag).

%% Cache the NIF-availability flag per process: checked on every
%% packet, and a process dictionary read beats a NIF call.
nif_enabled() ->
    case erlang:get(qc_nif) of
        undefined ->
            V = quic_crypto_nif:is_loaded(),
            erlang:put(qc_nif, V),
            V;
        V ->
            V
    end.

%% Per-process context cache. A connection holds a handful of live
%% keys (current + previous key phase per direction); stale entries
%% from key updates are few and die with the process.
ctx(Kind, Cipher, Key) ->
    cached({Kind, Cipher, ctx_id(Key)}, fun() ->
        quic_crypto_nif:new_aead_ctx(Cipher, key_bytes(Key), Kind =:= qc_enc)
    end).

hp_ctx(Cipher, Key) ->
    cached({qc_hp, Cipher, ctx_id(Key)}, fun() ->
        quic_crypto_nif:new_hp_ctx(Cipher, key_bytes(Key))
    end).

%% The id of a key the caller may have worked out already.
ctx_id({_Bytes, Id}) when Id =/= undefined -> Id;
ctx_id({Bytes, undefined}) -> key_id(Bytes);
ctx_id(Bytes) -> key_id(Bytes).

key_bytes({Bytes, _Id}) -> Bytes;
key_bytes(Bytes) -> Bytes.

%% @doc The AEAD key of a key set, with its context-cache id when
%% with_ids/1 worked it out. The packet protection functions take
%% either form.
-spec aead_key(#crypto_keys{}) -> key().
aead_key(#crypto_keys{key = Key, key_id = Id}) -> {Key, Id}.

%% @doc The header-protection key of a key set, as aead_key/1.
-spec hp_key(#crypto_keys{}) -> key().
hp_key(#crypto_keys{hp = HP, hp_id = Id}) -> {HP, Id}.

%% @doc Work out the context-cache ids of a key set once, so sealing and
%% opening packets with it hashes no key. Call it when the keys are
%% installed.
-spec with_ids(#crypto_keys{}) -> #crypto_keys{}.
with_ids(#crypto_keys{key = Key, hp = HP} = Keys) ->
    Keys#crypto_keys{key_id = key_id(Key), hp_id = key_id(HP)}.

%% @doc What a context cache is keyed by in place of the key, so the
%% process dictionary, which crash reports and sys:get_status/1 print,
%% holds no key. Two independent 32-bit hashes of a random key collide
%% with probability 2^-64.
-spec key_id(binary()) -> {non_neg_integer(), non_neg_integer()}.
key_id(Key) ->
    {erlang:phash2(Key, 1 bsl 32), erlang:phash2([Key], 1 bsl 32)}.

%% Look the context up, creating it on a miss. A creation failure
%% returns `error' rather than raising: every caller then takes the OTP
%% crypto path, which is the point of the NIF being optional.
cached(PdKey, New) ->
    case erlang:get(PdKey) of
        undefined ->
            case New() of
                {ok, Ctx} ->
                    erlang:put(PdKey, Ctx),
                    retain(PdKey),
                    {ok, Ctx};
                {error, _} ->
                    error
            end;
        Ctx ->
            {ok, Ctx}
    end.

%% Bound the cache. RFC 9001 section 6 keeps at most the current and
%% previous key phase live, but a key update fires every
%% ?AEAD_CONFIDENTIALITY_LIMIT packets and derives fresh keys each
%% time, so without eviction a long-lived bulk connection accumulates
%% one live EVP context per update. Evicting the oldest only costs
%% recreating it if it is asked for again.
retain(PdKey) ->
    Prev =
        case erlang:get(qc_ctx_live) of
            undefined -> [];
            L -> L
        end,
    Live = [PdKey | lists:delete(PdKey, Prev)],
    case length(Live) > ?MAX_CACHED_CTX of
        true ->
            {Keep, [Evict]} = lists:split(?MAX_CACHED_CTX, Live),
            erlang:erase(Evict),
            erlang:put(qc_ctx_live, Keep);
        false ->
            erlang:put(qc_ctx_live, Live)
    end.
