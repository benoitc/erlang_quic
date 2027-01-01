%%% -*- erlang -*-
%%%
%%% Encrypted address validation tokens for RFC 9000 Section 8.1.
%%%
%%% A NEW_TOKEN token travels in the clear in a later Initial, so it must
%%% show nothing that links the two connections, and each must be unique
%%% (Section 8.1.3). Both kinds are:
%%%
%%%   <<Nonce:12/binary, Sealed/binary, Tag:16/binary>>
%%%
%%% sealed with AES-256-GCM under a key made from the server-wide token
%%% secret, with a random nonce. Two bodies, told apart by the first byte:
%%%
%%%   retry:     <<1, IPTag, IP, Port:16, Ts:64, ODCIDLen, ODCID>>
%%%   new_token: <<2, IPTag, IP, Port:16, Ts:64>>

-module(quic_address_token).

-export([
    encode_retry/4,
    encode_new_token/3,
    decode/2,
    validate/2,
    matches_addr/2,
    new_used/1,
    first_use/4
]).

-type addr() :: {inet:ip_address(), inet:port_number()}.
-type kind() :: retry | new_token.

-define(KIND_RETRY, 1).
-define(KIND_NEW_TOKEN, 2).
-define(NONCE_LEN, 12).
-define(TAG_LEN, 16).
-define(DEFAULT_MAX_AGE_MS, 600000).
%% Used tokens a server remembers, about 1.8 MB.
-define(MAX_USED, 16384).

-export_type([kind/0, addr/0]).

%% @doc Encode a retry token binding a client address, timestamp, and
%% the original DCID from the Initial that triggered the retry.
-spec encode_retry(binary(), addr(), binary(), non_neg_integer()) -> binary().
encode_retry(Secret, Addr, ODCID, Ts) ->
    Body = <<
        ?KIND_RETRY,
        (encode_addr(Addr))/binary,
        Ts:64,
        (byte_size(ODCID)):8,
        ODCID/binary
    >>,
    seal(Secret, Body).

%% @doc Encode a NEW_TOKEN for a client address.
-spec encode_new_token(binary(), addr(), non_neg_integer()) -> binary().
encode_new_token(Secret, Addr, Ts) ->
    Body = <<?KIND_NEW_TOKEN, (encode_addr(Addr))/binary, Ts:64>>,
    seal(Secret, Body).

%% @doc Open a token. Returns the kind, bound address, timestamp, and (for
%% retries) the original DCID. One that this server did not make, or that
%% was changed, is `signature_mismatch'.
-spec decode(binary(), binary()) ->
    {ok, #{
        kind := kind(),
        addr := addr(),
        ts := non_neg_integer(),
        odcid := binary() | undefined
    }}
    | {error, term()}.
decode(Secret, Token) ->
    try
        do_decode(Secret, Token)
    catch
        _:_ -> {error, malformed_token}
    end.

do_decode(_Secret, Token) when byte_size(Token) < ?NONCE_LEN + ?TAG_LEN + 12 ->
    {error, too_short};
do_decode(Secret, Token) ->
    Len = byte_size(Token) - ?NONCE_LEN - ?TAG_LEN,
    <<Nonce:?NONCE_LEN/binary, Sealed:Len/binary, Tag:?TAG_LEN/binary>> = Token,
    case
        crypto:crypto_one_time_aead(
            aes_256_gcm, token_key(Secret), Nonce, Sealed, <<>>, Tag, false
        )
    of
        error -> {error, signature_mismatch};
        Body -> parse_body(Body)
    end.

parse_body(<<?KIND_RETRY, Rest/binary>>) ->
    {Addr, Rest1} = decode_addr(Rest),
    <<Ts:64, ODCIDLen:8, ODCID:ODCIDLen/binary>> = Rest1,
    {ok, #{kind => retry, addr => Addr, ts => Ts, odcid => ODCID}};
parse_body(<<?KIND_NEW_TOKEN, Rest/binary>>) ->
    {Addr, Rest1} = decode_addr(Rest),
    <<Ts:64>> = Rest1,
    {ok, #{kind => new_token, addr => Addr, ts => Ts, odcid => undefined}}.

%% @doc Validate a decoded token: the signature must match (checked in
%% decode/2) and the timestamp must be within `max_age_ms' of now. The
%% address is checked by the listener against the current source. The
%% retry token's ODCID is NOT compared here — it carries the client's
%% original DCID so the server can recover it for the
%% original_destination_connection_id transport param (RFC 9000 §7.3),
%% not to be matched against the retried Initial's DCID.
-spec validate(map(), #{max_age_ms => non_neg_integer()}) -> ok | {error, term()}.
validate(#{ts := Ts}, Opts) ->
    MaxAgeMs = maps:get(max_age_ms, Opts, ?DEFAULT_MAX_AGE_MS),
    NowMs = erlang:system_time(millisecond),
    Age = NowMs - Ts,
    check_age(Age, MaxAgeMs).

%% @doc Whether a decoded token was issued to this client address. A
%% NEW_TOKEN is for a later connection, which comes from a new ephemeral
%% port (RFC 9000 Section 8.1.3), so only its IP address must match.
-spec matches_addr(map(), addr()) -> boolean().
matches_addr(#{kind := new_token, addr := {IP, _}}, {IP, _}) -> true;
matches_addr(#{kind := retry, addr := Addr}, Addr) -> true;
matches_addr(_Decoded, _Addr) -> false.

%% @doc The table of NEW_TOKEN tokens already used, by issue time, so the
%% expired ones come first.
-spec new_used([term()]) -> ets:table().
new_used(EtsOpts) ->
    ets:new(quic_used_tokens, [ordered_set | EtsOpts]).

%% @doc Whether a NEW_TOKEN token within its lifetime is used for the
%% first time (RFC 9000 Section 8.1.4). With the table full the answer is
%% no: the client then validates its address with a Retry.
-spec first_use(ets:table(), binary(), map(), non_neg_integer()) -> boolean().
first_use(Used, Token, #{ts := Ts}, MaxAgeMs) ->
    %% Two for each one added, so the expired ones do not pile up.
    drop_expired(Used, erlang:system_time(millisecond) - MaxAgeMs, 2),
    ets:info(Used, size) < ?MAX_USED andalso
        ets:insert_new(Used, {{Ts, binary:part(Token, byte_size(Token), -?TAG_LEN)}}).

drop_expired(_Used, _Oldest, 0) ->
    ok;
drop_expired(Used, Oldest, N) ->
    case ets:first(Used) of
        {Ts, _} = Key when Ts < Oldest ->
            ets:delete(Used, Key),
            drop_expired(Used, Oldest, N - 1);
        _ ->
            ok
    end.

check_age(Age, _) when Age < 0 -> {error, token_from_future};
check_age(Age, MaxAgeMs) when Age > MaxAgeMs -> {error, token_expired};
check_age(_, _) -> ok.

%%====================================================================
%% Internal
%%====================================================================

seal(Secret, Body) ->
    Nonce = crypto:strong_rand_bytes(?NONCE_LEN),
    {Sealed, Tag} = crypto:crypto_one_time_aead(
        aes_256_gcm, token_key(Secret), Nonce, Body, <<>>, ?TAG_LEN, true
    ),
    <<Nonce/binary, Sealed/binary, Tag/binary>>.

%% Domain-separate the address-token key from the stateless-reset-token
%% key, which share the same server secret. Derived internally so all
%% encode/decode paths stay consistent without changing callers.
token_key(Secret) ->
    crypto:mac(hmac, sha256, Secret, <<"quic address validation token v2">>).

encode_addr({{A, B, C, D}, Port}) ->
    <<4:8, A:8, B:8, C:8, D:8, Port:16>>;
encode_addr({{A, B, C, D, E, F, G, H}, Port}) ->
    <<16:8, A:16, B:16, C:16, D:16, E:16, F:16, G:16, H:16, Port:16>>.

decode_addr(<<4:8, A:8, B:8, C:8, D:8, Port:16, Rest/binary>>) ->
    {{{A, B, C, D}, Port}, Rest};
decode_addr(<<16:8, A:16, B:16, C:16, D:16, E:16, F:16, G:16, H:16, Port:16, Rest/binary>>) ->
    {{{A, B, C, D, E, F, G, H}, Port}, Rest}.
