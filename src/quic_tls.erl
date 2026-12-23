%%% -*- erlang -*-
%%%
%%% QUIC TLS 1.3 Message Handling
%%% RFC 9846 - TLS 1.3
%%% RFC 9001 - Using TLS to Secure QUIC
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%
%%% @doc TLS 1.3 message generation and parsing for QUIC.
%%%
%%% This module handles TLS 1.3 handshake messages as they appear in
%%% QUIC CRYPTO frames. Messages are encoded without the TLS record layer.
%%%
%%% == TLS Messages in QUIC ==
%%%
%%% QUIC uses TLS 1.3 for the cryptographic handshake, but without the
%%% TLS record layer. TLS handshake messages are sent directly in
%%% CRYPTO frames.
%%%

-module(quic_tls).

-include("quic.hrl").
-include_lib("public_key/include/public_key.hrl").

-export([
    %% ClientHello
    build_client_hello/1,

    %% Server message parsing (client-side)
    parse_server_hello/1,
    parse_encrypted_extensions/1,
    parse_certificate/1,
    parse_certificate_verify/1,
    parse_finished/1,

    %% Client Finished
    build_finished/1,
    verify_finished/3,
    verify_finished/4,

    %% Server-side message building
    parse_client_hello/1,
    build_server_hello/1,
    build_hello_retry_request/3,
    build_encrypted_extensions/1,
    build_certificate/2,
    build_certificate_verify/3,

    %% Transport parameters
    encode_transport_params/1,
    decode_transport_params/1,
    validate_transport_param_constraints/1,

    %% Preferred address (RFC 9000 Section 9.6)
    encode_preferred_address/1,
    decode_preferred_address/1,

    %% TLS message framing
    encode_handshake_message/2,
    decode_handshake_message/1,

    %% Client certificate support (mutual TLS)
    build_certificate_request/1,
    build_certificate_request/2,
    parse_certificate_request/1,
    build_certificate_verify_client/3,
    verify_certificate_verify/4,

    %% TLS 1.3 External PSK (RFC 9846 §4.3.11)
    select_psk/6,
    verify_resumption_binder/6,
    parse_extensions_ordered/1
]).

%%====================================================================
%% ClientHello
%%====================================================================

%% @doc Build a TLS 1.3 ClientHello message for QUIC.
%% Options:
%%   - server_name: SNI hostname (binary)
%%   - alpn: List of ALPN protocols (list of binaries)
%%   - transport_params: QUIC transport parameters (map)
%%   - session_ticket: #session_ticket{} for resumption with PSK (optional)
%%   - hrr_transcript: message_hash(CH1) and the HelloRetryRequest, when
%%     this is the ClientHello that answers one
%%   - cookie: the HelloRetryRequest's cookie, sent back
%%   - key_pair: the key share to send, generated when absent
%%
%% Returns: {ClientHelloMsg, PrivateKey, Random}
-spec build_client_hello(map()) -> {binary(), quic_crypto:kex_private(), binary()}.
build_client_hello(Opts) ->
    %% Key-share group: the head of `groups' (default x25519). The
    %% remaining groups are advertised in supported_groups so the
    %% server can request one via HelloRetryRequest.
    Groups = maps:get(groups, Opts, default_groups()),
    %% Group that gets the key_share entry: the head of `groups', or an
    %% explicit override (used by a HelloRetryRequest retry where
    %% supported_groups is unchanged but the share moves to the
    %% server-selected group).
    HeadGroup = maps:get(key_share_group, Opts, hd(Groups)),
    {PubKey, PrivKey} =
        case maps:get(key_pair, Opts, undefined) of
            undefined -> quic_crypto:generate_key_pair(HeadGroup);
            KeyPair -> KeyPair
        end,

    %% On a HelloRetryRequest retry, CH2 MUST reuse CH1's random and
    %% legacy_session_id (RFC 9846 §4.2.2).
    Random =
        case maps:get(retry_random, Opts, undefined) of
            undefined -> crypto:strong_rand_bytes(32);
            R when is_binary(R) -> R
        end,
    Opts1 = Opts#{
        groups => Groups,
        head_group => HeadGroup,
        session_id => maps:get(retry_session_id, Opts, <<>>)
    },

    %% Resolve PSK offer (resumption ticket or external PSK). The
    %% caller is responsible for ensuring at most one is supplied;
    %% psk_offer_from_opts/1 raises {bad_opts, psk_conflict} otherwise.
    case psk_offer_from_opts(Opts1) of
        undefined ->
            build_client_hello_standard(Random, PubKey, PrivKey, Opts1);
        #psk_offer{} = Offer ->
            build_client_hello_with_psk(Random, PubKey, PrivKey, Opts1, Offer)
    end.

%% @private Default key-exchange groups (wire-compatible with the
%% pre-multigroup behaviour: x25519 only).
default_groups() -> [x25519].

%% @private Default advertised signature schemes, identical to the
%% historical hardcoded ClientHello list.
default_sig_algs() ->
    [ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ed25519].

%% @private Named-group atom to RFC 9846 §4.3.7 wire code.
group_to_code(x25519) -> ?GROUP_X25519;
group_to_code(secp256r1) -> ?GROUP_SECP256R1;
group_to_code(secp384r1) -> ?GROUP_SECP384R1;
group_to_code(x25519mlkem768) -> ?GROUP_X25519MLKEM768.

%% @private Signature-scheme atom to RFC 9846 §4.3.3 wire code.
sig_alg_to_code(ecdsa_secp256r1_sha256) -> ?SIG_ECDSA_SECP256R1_SHA256;
sig_alg_to_code(ecdsa_secp384r1_sha384) -> ?SIG_ECDSA_SECP384R1_SHA384;
sig_alg_to_code(rsa_pss_rsae_sha256) -> ?SIG_RSA_PSS_RSAE_SHA256;
sig_alg_to_code(rsa_pss_rsae_sha384) -> ?SIG_RSA_PSS_RSAE_SHA384;
sig_alg_to_code(rsa_pss_rsae_sha512) -> ?SIG_RSA_PSS_RSAE_SHA512;
sig_alg_to_code(ed25519) -> ?SIG_ED25519;
sig_alg_to_code(rsa_pkcs1_sha256) -> ?SIG_RSA_PKCS1_SHA256.

%% @private Resolve external_psk/session_ticket into a #psk_offer{}.
psk_offer_from_opts(Opts) ->
    Ticket = maps:get(session_ticket, Opts, undefined),
    Ext = maps:get(external_psk, Opts, undefined),
    case {Ticket, Ext} of
        {undefined, undefined} -> undefined;
        {_, undefined} -> psk_offer_from_ticket(Ticket);
        {undefined, _} -> psk_offer_from_external(Ext);
        {_, _} -> error({bad_opts, psk_conflict})
    end.

psk_offer_from_ticket(#session_ticket{} = Ticket) ->
    Secret = quic_ticket:derive_psk(Ticket#session_ticket.resumption_secret, Ticket),
    Now = erlang:system_time(second),
    TicketAge = (Now - Ticket#session_ticket.received_at) * 1000,
    Age = (TicketAge + Ticket#session_ticket.age_add) band 16#FFFFFFFF,
    #psk_offer{
        type = resumption,
        identity = Ticket#session_ticket.ticket,
        age = Age,
        secret = Secret,
        cipher = Ticket#session_ticket.cipher,
        modes = [psk_dhe_ke],
        early_data = Ticket#session_ticket.max_early_data > 0
    }.

psk_offer_from_external({Identity, Secret}) ->
    psk_offer_from_external({Identity, Secret, [psk_dhe_ke]});
psk_offer_from_external({Identity, Secret, Modes}) when
    is_binary(Identity),
    byte_size(Identity) > 0,
    is_binary(Secret),
    byte_size(Secret) > 0,
    is_list(Modes),
    Modes =/= []
->
    %% Currently only TLS_AES_128_GCM_SHA256 is supported; binder
    %% length, key schedule hash and HKDF all key off this. When more
    %% suites land, surface a `cipher' option here.
    #psk_offer{
        type = external,
        identity = Identity,
        age = 0,
        secret = Secret,
        cipher = aes_128_gcm,
        modes = validate_psk_modes(Modes)
    };
psk_offer_from_external(Other) ->
    error({bad_opts, {external_psk, Other}}).

validate_psk_modes(Modes) ->
    Allowed = [psk_dhe_ke, psk_ke],
    case [M || M <- Modes, not lists:member(M, Allowed)] of
        [] -> Modes;
        Bad -> error({bad_opts, {unsupported_psk_modes, Bad}})
    end.

%% The offered suites come from the `ciphers' option; the hardcoded
%% AES-128-only offer meant the server's choice was never really a
%% choice, and a peer that requires another suite failed the handshake.
client_cipher_suites(Opts) ->
    Ciphers = maps:get(ciphers, Opts, quic_crypto:default_cipher_preference()),
    <<<<(suite_from_cipher(C)):16>> || C <- Ciphers>>.

suite_from_cipher(aes_128_gcm) -> ?TLS_AES_128_GCM_SHA256;
suite_from_cipher(aes_256_gcm) -> ?TLS_AES_256_GCM_SHA384;
suite_from_cipher(chacha20_poly1305) -> ?TLS_CHACHA20_POLY1305_SHA256.

%% Build standard ClientHello without PSK
build_client_hello_standard(Random, PubKey, PrivKey, Opts) ->
    %% Build extensions
    Extensions = build_client_hello_extensions(PubKey, Opts),

    %% Legacy session ID (empty for TLS 1.3, or CH1's value on retry)
    SessionId = maps:get(session_id, Opts, <<>>),

    %% Cipher suites (TLS 1.3 only)
    CipherSuites = client_cipher_suites(Opts),

    %% Legacy compression methods (null only)
    CompressionMethods = <<1, 0>>,

    %% Build ClientHello body
    ClientHello = <<
        % legacy_version (always 0x0303)
        ?TLS_VERSION_1_2:16,
        % random
        Random:32/binary,
        % legacy_session_id length
        (byte_size(SessionId)):8,
        % legacy_session_id
        SessionId/binary,
        % cipher_suites length
        (byte_size(CipherSuites)):16,
        % cipher_suites
        CipherSuites/binary,
        % legacy_compression_methods
        CompressionMethods/binary,
        % extensions length
        (byte_size(Extensions)):16,
        % extensions
        Extensions/binary
    >>,

    %% Wrap in handshake message
    Msg = encode_handshake_message(?TLS_CLIENT_HELLO, ClientHello),
    {Msg, PrivKey, Random}.

%% Build ClientHello with `pre_shared_key' extension for either a
%% resumption ticket or an external PSK.
%% RFC 9846 §4.3.11: pre_shared_key MUST be the last extension; the
%% binder is computed over the truncated ClientHello (everything
%% before the binders section).
build_client_hello_with_psk(Random, PubKey, PrivKey, Opts, #psk_offer{} = Offer) ->
    #psk_offer{
        identity = Identity,
        age = Age,
        secret = Secret,
        cipher = Cipher,
        modes = Modes,
        type = OfferType,
        early_data = OfferEarlyData
    } = Offer,

    %% Base extensions advertise the configured PSK modes (drives the
    %% server's `psk_key_exchange_modes' decision).
    OptsWithModes = Opts#{psk_modes => Modes},
    BaseExtensions0 = build_client_hello_extensions(PubKey, OptsWithModes),
    %% RFC 9846 §4.3.10 / RFC 9001 §4.6.1: offer 0-RTT by carrying an empty
    %% early_data extension in the ClientHello (before pre_shared_key, which
    %% must remain the last extension), and only on a ticket that allows it.
    BaseExtensions =
        case OfferEarlyData andalso not maps:is_key(hrr_transcript, Opts) of
            true ->
                <<BaseExtensions0/binary, (encode_extension(?EXT_EARLY_DATA, <<>>))/binary>>;
            false ->
                BaseExtensions0
        end,

    %% Binder length comes from the negotiated hash (32 for SHA-256, 48 for SHA-384).
    Hash = quic_crypto:cipher_to_hash(Cipher),
    BinderLen = quic_crypto:hash_len(Hash),

    %% PskIdentity: identity<1..2^16-1>, obfuscated_ticket_age.
    %% External PSK uses age = 0 per RFC 9846 §4.3.11.
    IdentityLen = byte_size(Identity),
    PskIdentity = <<IdentityLen:16, Identity/binary, Age:32>>,
    IdentitiesLen = byte_size(PskIdentity),
    Identities = <<IdentitiesLen:16, PskIdentity/binary>>,

    BinderPlaceholder = <<0:BinderLen/unit:8>>,
    BindersSection = <<(BinderLen + 1):16, BinderLen:8, BinderPlaceholder/binary>>,

    PskExtBody = <<Identities/binary, BindersSection/binary>>,
    PskExtLen = byte_size(PskExtBody),
    PskExt = <<?EXT_PRE_SHARED_KEY:16, PskExtLen:16, PskExtBody/binary>>,

    AllExtensions = <<BaseExtensions/binary, PskExt/binary>>,
    ExtensionsLen = byte_size(AllExtensions),

    SessionId = maps:get(session_id, Opts, <<>>),
    CipherSuites = client_cipher_suites(Opts),
    CompressionMethods = <<1, 0>>,

    ClientHelloBody = <<
        ?TLS_VERSION_1_2:16,
        Random:32/binary,
        (byte_size(SessionId)):8,
        SessionId/binary,
        (byte_size(CipherSuites)):16,
        CipherSuites/binary,
        CompressionMethods/binary,
        ExtensionsLen:16,
        AllExtensions/binary
    >>,

    %% Truncate before the binders section to feed the binder HMAC.
    BindersSectionLen = byte_size(BindersSection),
    TruncatedLen = byte_size(ClientHelloBody) - BindersSectionLen,
    <<TruncatedBody:TruncatedLen/binary, _/binary>> = ClientHelloBody,
    %% RFC 9846 §4.3.11.2: the binder transcript keeps every length field
    %% (including the handshake-message length) at its final post-binder
    %% value; only the binder bytes are removed. So encode the full body and
    %% strip the binders off the end, preserving the full-length header.
    FullMsg = encode_handshake_message(?TLS_CLIENT_HELLO, ClientHelloBody),
    TruncatedMsg = binary:part(FullMsg, 0, byte_size(FullMsg) - BindersSectionLen),

    EarlySecret = quic_crypto:derive_early_secret(Cipher, Secret),
    %% After a HelloRetryRequest the binder also covers message_hash(CH1) and the HRR.
    Prefix = maps:get(hrr_transcript, Opts, <<>>),
    TruncatedHash = quic_crypto:transcript_hash(Cipher, <<Prefix/binary, TruncatedMsg/binary>>),
    Binder = quic_crypto:compute_psk_binder(Cipher, EarlySecret, TruncatedHash, OfferType),

    FinalBindersSection = <<(BinderLen + 1):16, BinderLen:8, Binder/binary>>,
    FinalClientHello = <<TruncatedBody/binary, FinalBindersSection/binary>>,

    Msg = encode_handshake_message(?TLS_CLIENT_HELLO, FinalClientHello),
    {Msg, PrivKey, Random}.

%% Build ClientHello extensions
build_client_hello_extensions(PubKey, Opts) ->
    ServerName = maps:get(server_name, Opts, undefined),
    Alpn = maps:get(alpn, Opts, []),
    TransportParams = maps:get(transport_params, Opts, #{}),

    %% Supported versions (TLS 1.3 only)
    %% Length is in bytes (2 bytes per version), not version count
    SupportedVersions = encode_extension(
        ?EXT_SUPPORTED_VERSIONS,
        <<2, ?TLS_VERSION_1_3:16>>
    ),

    %% Supported groups: every entry the client offers (head gets a
    %% key_share below; the rest are HRR-eligible).
    Groups = maps:get(groups, Opts, default_groups()),
    GroupCodes = iolist_to_binary([<<(group_to_code(G)):16>> || G <- Groups]),
    SupportedGroups = encode_extension(
        ?EXT_SUPPORTED_GROUPS,
        <<(byte_size(GroupCodes)):16, GroupCodes/binary>>
    ),

    %% Signature algorithms (caller-configurable; defaults to the
    %% historical wire list).
    SigAlgAtoms = maps:get(signature_algs, Opts, default_sig_algs()),
    SigAlgCodes = iolist_to_binary([<<(sig_alg_to_code(A)):16>> || A <- SigAlgAtoms]),
    SigAlgs = encode_extension(
        ?EXT_SIGNATURE_ALGORITHMS,
        <<(byte_size(SigAlgCodes)):16, SigAlgCodes/binary>>
    ),

    %% Key share: single entry for the head group.
    HeadGroup = maps:get(head_group, Opts, hd(Groups)),
    KeyShareEntry = <<(group_to_code(HeadGroup)):16, (byte_size(PubKey)):16, PubKey/binary>>,
    KeyShare = encode_extension(
        ?EXT_KEY_SHARE,
        <<(byte_size(KeyShareEntry)):16, KeyShareEntry/binary>>
    ),

    %% Server Name Indication
    SNI =
        case sni_host_name(ServerName) of
            undefined ->
                <<>>;
            Name when is_binary(Name) ->
                NameLen = byte_size(Name),
                NameList = <<0, NameLen:16, Name/binary>>,
                encode_extension(
                    ?EXT_SERVER_NAME,
                    <<(byte_size(NameList)):16, NameList/binary>>
                )
        end,

    %% ALPN
    AlpnExt =
        case Alpn of
            [] ->
                <<>>;
            Protocols ->
                ProtocolList = encode_alpn_list(Protocols),
                encode_extension(
                    ?EXT_ALPN,
                    <<(byte_size(ProtocolList)):16, ProtocolList/binary>>
                )
        end,

    %% QUIC Transport Parameters
    TransportParamsData = encode_transport_params(TransportParams),
    TransportParamsExt = encode_extension(
        ?EXT_QUIC_TRANSPORT_PARAMS,
        TransportParamsData
    ),

    %% PSK Key Exchange Modes: list of bytes per RFC 9846 §4.3.9.
    %% Defaults to `psk_dhe_ke' only; callers offering external PSK
    %% may pass `psk_modes => [psk_ke, psk_dhe_ke]` etc.
    Modes = maps:get(psk_modes, Opts, [psk_dhe_ke]),
    ModeBytes = iolist_to_binary([encode_psk_mode(M) || M <- Modes]),
    PskModes = encode_extension(
        ?EXT_PSK_KEY_EXCHANGE_MODES,
        <<(byte_size(ModeBytes)):8, ModeBytes/binary>>
    ),

    Cookie =
        case maps:get(cookie, Opts, undefined) of
            undefined -> <<>>;
            C -> encode_extension(?EXT_COOKIE, <<(byte_size(C)):16, C/binary>>)
        end,

    iolist_to_binary([
        SupportedVersions,
        SupportedGroups,
        SigAlgs,
        KeyShare,
        SNI,
        AlpnExt,
        TransportParamsExt,
        PskModes,
        Cookie
    ]).

%% RFC 6066 Section 3: HostName is a DNS host name in ASCII without a
%% trailing dot. An IP literal, bracketed or not, is not sent; neither
%% is a name that is not a valid host name.
sni_host_name(Name) when is_binary(Name) ->
    case quic_cert:host_address(Name) of
        {ok, _} -> undefined;
        error -> sni_dns_name(Name)
    end;
sni_host_name(undefined) ->
    undefined.

sni_dns_name(Name) ->
    case quic_cert:dns_name(Name) of
        {ok, HostName} -> HostName;
        error -> undefined
    end.

encode_alpn_list(Protocols) ->
    iolist_to_binary([<<(byte_size(P)):8, P/binary>> || P <- Protocols]).

%%====================================================================
%% Server Message Parsing
%%====================================================================

%% @doc Parse a ServerHello message.
%% Returns server's public key and selected cipher suite.
-spec parse_server_hello(binary()) ->
    {ok, #{
        public_key := binary() | undefined,
        selected_group := atom() | undefined,
        cipher := atom(),
        random := binary(),
        session_id := binary(),
        extensions := map(),
        selected_psk_identity => non_neg_integer()
    }}
    | {hrr, #{
        cipher := atom(),
        selected_group := atom() | unknown | undefined,
        cookie := binary() | undefined,
        session_id := binary(),
        extensions := map()
    }}
    | {error, term()}.
parse_server_hello(<<
    LegacyVersion:16,
    Random:32/binary,
    SessionIdLen:8,
    SessionId:SessionIdLen/binary,
    CipherSuite:16,
    Compression:8,
    ExtensionsLen:16,
    Extensions:ExtensionsLen/binary
>>) when SessionIdLen =< 32 ->
    case parse_extensions(Extensions) of
        {ok, ExtMap} ->
            %% RFC 9846 Sections 4.2.3 and 4.2.4: the version first, then
            %% the legacy fields.
            Checks = [
                selected_version(ExtMap),
                server_legacy_version(LegacyVersion),
                tls13_suite(CipherSuite),
                null_compression(<<Compression>>)
            ],
            case first_error(Checks) of
                ok -> parse_server_hello_extensions(Random, SessionId, CipherSuite, ExtMap);
                Error -> Error
            end;
        Error ->
            Error
    end;
parse_server_hello(_) ->
    {error, decode_error}.

server_legacy_version(?TLS_VERSION_1_2) -> ok;
server_legacy_version(_) -> {error, protocol_version}.

tls13_suite(?TLS_AES_128_GCM_SHA256) -> ok;
tls13_suite(?TLS_AES_256_GCM_SHA384) -> ok;
tls13_suite(?TLS_CHACHA20_POLY1305_SHA256) -> ok;
tls13_suite(_) -> {error, illegal_parameter}.

%% RFC 9846 Section 4.3.1: a ServerHello or HelloRetryRequest names
%% TLS 1.3 in supported_versions; without it the server picked an older
%% version, which QUIC does not allow (RFC 9001 Section 4.2).
selected_version(ExtMap) ->
    case maps:find(?EXT_SUPPORTED_VERSIONS, ExtMap) of
        {ok, <<?TLS_VERSION_1_3:16>>} -> ok;
        {ok, <<_:16>>} -> {error, illegal_parameter};
        {ok, _} -> {error, decode_error};
        error -> {error, protocol_version}
    end.

%% HelloRetryRequest (RFC 9846 §4.2.4): a ServerHello whose random is
%% the HRR sentinel. Its key_share extension, if any, carries only the
%% selected group (KeyShareHelloRetryRequest); its cookie, if any, goes
%% back in the next ClientHello (RFC 9846 Section 4.3.2).
parse_server_hello_extensions(?TLS_HRR_RANDOM, SessionId, CipherSuite, ExtMap) ->
    Group =
        case maps:find(?EXT_KEY_SHARE, ExtMap) of
            {ok, <<GroupCode:16>>} -> {ok, code_to_group(GroupCode)};
            {ok, _} -> error;
            error -> {ok, undefined}
        end,
    Cookie =
        case maps:find(?EXT_COOKIE, ExtMap) of
            {ok, <<Len:16, C:Len/binary>>} when Len > 0 -> {ok, C};
            {ok, _} -> error;
            error -> {ok, undefined}
        end,
    case {Group, Cookie} of
        {{ok, SelectedGroup}, {ok, CookieData}} ->
            {hrr, #{
                cipher => cipher_from_suite(CipherSuite),
                selected_group => SelectedGroup,
                cookie => CookieData,
                session_id => SessionId,
                extensions => ExtMap
            }};
        _ ->
            {error, decode_error}
    end;
parse_server_hello_extensions(Random, SessionId, CipherSuite, ExtMap) ->
    Cipher = cipher_from_suite(CipherSuite),
    SelectedPsk =
        case maps:find(?EXT_PRE_SHARED_KEY, ExtMap) of
            {ok, <<Idx:16>>} -> Idx;
            {ok, _} -> malformed;
            error -> undefined
        end,
    KeyShareResult =
        case maps:find(?EXT_KEY_SHARE, ExtMap) of
            _ when SelectedPsk =:= malformed ->
                {error, decode_error};
            {ok, KeyShareData} ->
                parse_server_key_share(KeyShareData);
            error when SelectedPsk =/= undefined ->
                %% psk_ke handshake: no DHE → public_key=undefined.
                {ok, {undefined, undefined}};
            error ->
                {error, missing_extension}
        end,
    case KeyShareResult of
        {ok, {SelectedGroup, PubKey}} ->
            Base = #{
                public_key => PubKey,
                selected_group => SelectedGroup,
                cipher => Cipher,
                random => Random,
                session_id => SessionId,
                extensions => ExtMap
            },
            Result =
                case SelectedPsk of
                    undefined -> Base;
                    Idx2 -> Base#{selected_psk_identity => Idx2}
                end,
            {ok, Result};
        Error ->
            Error
    end.

%% @doc Parse EncryptedExtensions message.
%% The `early_data' field signals whether the server accepted 0-RTT by
%% echoing an empty `early_data' extension (RFC 9846 §4.3.10, RFC 9001
%% §4.6.2). Presence is the entire signal; the extension body is empty
%% on the EE path.
-spec parse_encrypted_extensions(binary()) ->
    {ok, #{
        alpn => binary(),
        transport_params => map(),
        transport_params_status => ok | missing | {error, term()},
        early_data => boolean()
    }}
    | {error, term()}.
parse_encrypted_extensions(<<ExtensionsLen:16, Extensions:ExtensionsLen/binary>>) ->
    Specs = [
        {alpn, ?EXT_ALPN, fun selected_alpn/1, undefined},
        {early_data, ?EXT_EARLY_DATA, fun empty_ext/1, false},
        {server_name, ?EXT_SERVER_NAME, fun empty_ext/1, false},
        {supported_groups, ?EXT_SUPPORTED_GROUPS, fun u16_list/1, []}
    ],
    case parse_extensions(Extensions) of
        {ok, ExtMap} ->
            case decode_extensions(Specs, ExtMap) of
                {ok, #{alpn := Alpn, early_data := EarlyData}} ->
                    {TransportParams, TPStatus} = transport_params_ext(ExtMap),
                    {ok, #{
                        alpn => Alpn,
                        transport_params => TransportParams,
                        transport_params_status => TPStatus,
                        early_data => EarlyData
                    }};
                Error ->
                    Error
            end;
        Error ->
            Error
    end;
parse_encrypted_extensions(_) ->
    {error, decode_error}.

%% RFC 7301 Section 3.1: the server's list holds exactly one name.
selected_alpn(<<ListLen:16, ProtoLen:8, Proto:ProtoLen/binary>>) when
    ProtoLen > 0, ListLen =:= ProtoLen + 1
->
    {ok, Proto};
selected_alpn(_) ->
    error.

%% The quic_transport_parameters extension, decoded, and whether it was
%% there and valid (RFC 9001 Section 8.2). The map is empty unless it was.
transport_params_ext(ExtMap) ->
    case maps:find(?EXT_QUIC_TRANSPORT_PARAMS, ExtMap) of
        {ok, TPData} ->
            case decode_transport_params(TPData) of
                {ok, TP} -> {TP, ok};
                {error, _} = Error -> {#{}, Error}
            end;
        error ->
            {#{}, missing}
    end.

%% @doc Parse Certificate message.
-spec parse_certificate(binary()) ->
    {ok, #{context := binary(), certificates := [binary()]}}
    | {error, term()}.
parse_certificate(
    <<ContextLen:8, Context:ContextLen/binary, CertsLen:24, CertsData:CertsLen/binary>>
) ->
    case parse_certificate_list(CertsData, []) of
        {ok, Certs} -> {ok, #{context => Context, certificates => Certs}};
        error -> {error, decode_error}
    end;
parse_certificate(_) ->
    {error, decode_error}.

parse_certificate_list(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
parse_certificate_list(
    <<CertLen:24, Cert:CertLen/binary, ExtLen:16, Ext:ExtLen/binary, Rest/binary>>, Acc
) when CertLen > 0 ->
    case parse_extensions_ordered(Ext) of
        {ok, _} -> parse_certificate_list(Rest, [Cert | Acc]);
        {error, _} -> error
    end;
parse_certificate_list(_, _Acc) ->
    error.

%% @doc Parse CertificateVerify message.
-spec parse_certificate_verify(binary()) ->
    {ok, #{algorithm := non_neg_integer(), signature := binary()}}
    | {error, term()}.
parse_certificate_verify(<<Algorithm:16, SigLen:16, Signature:SigLen/binary>>) ->
    {ok, #{algorithm => Algorithm, signature => Signature}};
parse_certificate_verify(_) ->
    {error, decode_error}.

%% @doc Parse Finished message.
-spec parse_finished(binary()) -> {ok, binary()} | {error, term()}.
parse_finished(VerifyData) when byte_size(VerifyData) >= 32 ->
    %% The verify_data length depends on the negotiated hash (32 for
    %% SHA-256, 48 for SHA-384), so return the whole body and let
    %% verification compare.
    {ok, VerifyData};
parse_finished(_) ->
    {error, invalid_finished}.

%%====================================================================
%% Client Finished
%%====================================================================

%% @doc Build a Finished message.
%% VerifyData should be computed using quic_crypto:compute_finished_verify/2.
-spec build_finished(binary()) -> binary().
build_finished(VerifyData) ->
    encode_handshake_message(?TLS_FINISHED, VerifyData).

%% @doc Verify a Finished message (default SHA-256).
%% TrafficSecret is the sender's traffic secret.
%% TranscriptHash is the hash of all messages up to (but not including) Finished.
-spec verify_finished(binary(), binary(), binary()) -> boolean().
verify_finished(ReceivedVerifyData, TrafficSecret, TranscriptHash) ->
    FinishedKey = quic_crypto:derive_finished_key(TrafficSecret),
    ExpectedVerifyData = quic_crypto:compute_finished_verify(FinishedKey, TranscriptHash),
    hash_equals(ReceivedVerifyData, ExpectedVerifyData).

%% @doc Verify a Finished message with cipher-specific hash.
-spec verify_finished(binary(), binary(), binary(), atom()) -> boolean().
verify_finished(ReceivedVerifyData, TrafficSecret, TranscriptHash, Cipher) ->
    FinishedKey = quic_crypto:derive_finished_key(Cipher, TrafficSecret),
    ExpectedVerifyData = quic_crypto:compute_finished_verify(Cipher, FinishedKey, TranscriptHash),
    hash_equals(ReceivedVerifyData, ExpectedVerifyData).

%% crypto:hash_equals/2 raises badarg on length mismatch; a wrong-length
%% verify_data is a verification failure, not a crash.
hash_equals(A, B) when byte_size(A) =:= byte_size(B) ->
    crypto:hash_equals(A, B);
hash_equals(_, _) ->
    false.

%%====================================================================
%% Transport Parameters
%%====================================================================

%% @doc Encode QUIC transport parameters.
%% Params is a map with keys like:
%%   original_dcid, max_idle_timeout, max_udp_payload_size,
%%   initial_max_data, initial_max_stream_data_bidi_local, etc.
-spec encode_transport_params(map()) -> binary().
encode_transport_params(Params) ->
    Encoded = maps:fold(
        fun(Key, Value, Acc) ->
            case encode_transport_param(Key, Value) of
                <<>> -> Acc;
                Bin -> [Bin | Acc]
            end
        end,
        [],
        Params
    ),
    iolist_to_binary(lists:reverse(Encoded)).

encode_transport_param(original_dcid, Value) ->
    encode_tp(?TP_ORIGINAL_DCID, Value);
encode_transport_param(version_information, {Chosen, Available}) ->
    %% RFC 9368 §3: Chosen Version followed by Available Versions.
    Avail = <<<<V:32>> || V <- Available>>,
    encode_tp(?TP_VERSION_INFORMATION, <<Chosen:32, Avail/binary>>);
encode_transport_param(max_idle_timeout, Value) ->
    encode_tp(?TP_MAX_IDLE_TIMEOUT, quic_varint:encode(Value));
encode_transport_param(max_udp_payload_size, Value) ->
    encode_tp(?TP_MAX_UDP_PAYLOAD_SIZE, quic_varint:encode(Value));
encode_transport_param(initial_max_data, Value) ->
    encode_tp(?TP_INITIAL_MAX_DATA, quic_varint:encode(Value));
encode_transport_param(initial_max_stream_data_bidi_local, Value) ->
    encode_tp(?TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, quic_varint:encode(Value));
encode_transport_param(initial_max_stream_data_bidi_remote, Value) ->
    encode_tp(?TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, quic_varint:encode(Value));
encode_transport_param(initial_max_stream_data_uni, Value) ->
    encode_tp(?TP_INITIAL_MAX_STREAM_DATA_UNI, quic_varint:encode(Value));
encode_transport_param(initial_max_streams_bidi, Value) ->
    encode_tp(?TP_INITIAL_MAX_STREAMS_BIDI, quic_varint:encode(Value));
encode_transport_param(initial_max_streams_uni, Value) ->
    encode_tp(?TP_INITIAL_MAX_STREAMS_UNI, quic_varint:encode(Value));
encode_transport_param(ack_delay_exponent, Value) ->
    encode_tp(?TP_ACK_DELAY_EXPONENT, quic_varint:encode(Value));
encode_transport_param(max_ack_delay, Value) ->
    encode_tp(?TP_MAX_ACK_DELAY, quic_varint:encode(Value));
encode_transport_param(disable_active_migration, true) ->
    encode_tp(?TP_DISABLE_ACTIVE_MIGRATION, <<>>);
encode_transport_param(active_connection_id_limit, Value) ->
    encode_tp(?TP_ACTIVE_CONNECTION_ID_LIMIT, quic_varint:encode(Value));
encode_transport_param(initial_scid, Value) ->
    encode_tp(?TP_INITIAL_SCID, Value);
encode_transport_param(retry_scid, Value) ->
    encode_tp(?TP_RETRY_SCID, Value);
encode_transport_param(stateless_reset_token, Value) ->
    encode_tp(?TP_STATELESS_RESET_TOKEN, Value);
encode_transport_param(preferred_address, #preferred_address{} = PA) ->
    encode_tp(?TP_PREFERRED_ADDRESS, encode_preferred_address(PA));
encode_transport_param(max_datagram_frame_size, Value) when Value > 0 ->
    encode_tp(?TP_MAX_DATAGRAM_FRAME_SIZE, quic_varint:encode(Value));
%% draft-ietf-quic-reliable-stream-reset-11 Section 3 - Reliable RESET_STREAM
encode_transport_param(reset_stream_at, true) ->
    <<
        (encode_tp(?TP_RESET_STREAM_AT, <<>>))/binary,
        (encode_tp(?TP_RESET_STREAM_AT_DRAFT07, <<>>))/binary
    >>;
%% draft-ietf-quic-ack-frequency-14 Section 3
encode_transport_param(min_ack_delay, Value) ->
    encode_tp(?TP_MIN_ACK_DELAY, quic_varint:encode(Value));
encode_transport_param(_, _) ->
    <<>>.

encode_tp(Id, Value) ->
    IdBin = quic_varint:encode(Id),
    LenBin = quic_varint:encode(byte_size(Value)),
    <<IdBin/binary, LenBin/binary, Value/binary>>.

%% @doc Decode QUIC transport parameters.
%% RFC 9000 Section 7.4: Validates against duplicate parameters and semantic constraints
-spec decode_transport_params(binary()) -> {ok, map()} | {error, term()}.
decode_transport_params(Data) ->
    try
        case decode_transport_params_loop(Data, #{}, #{}) of
            {ok, Params} -> validate_transport_params(merge_reset_stream_at(Params));
            Error -> Error
        end
    catch
        error:_ -> {error, invalid_transport_params}
    end.

%% Unknown ids are ignored (RFC 9000 Section 7.4.2), apart from being
%% remembered here to find one sent twice.
decode_transport_params_loop(<<>>, Acc, _Unknown) ->
    {ok, Acc};
decode_transport_params_loop(Data, Acc, Unknown) ->
    {Id, Rest1} = quic_varint:decode(Data),
    {Len, Rest2} = quic_varint:decode(Rest1),
    <<Value:Len/binary, Rest3/binary>> = Rest2,
    Key = tp_id_to_key(Id),
    %% RFC 9000 Section 7.4: Duplicate transport parameters MUST be treated as error
    case {Key, is_map_key(Key, Acc) orelse is_map_key(Key, Unknown)} of
        {_, true} ->
            {error, {transport_parameter_error, duplicate_parameter, Key}};
        {{unknown, _}, false} ->
            decode_transport_params_loop(Rest3, Acc, Unknown#{Key => []});
        {_, false} ->
            decode_transport_params_loop(Rest3, Acc#{Key => decode_tp_value(Id, Value)}, Unknown)
    end.

%% Either reset_stream_at id, or both, enables it; each must be empty, so both agree.
merge_reset_stream_at(Params) ->
    case maps:take(reset_stream_at_draft07, Params) of
        {true, Rest} -> Rest#{reset_stream_at => true};
        error -> Params
    end.

%% @doc Validate transport parameter semantic constraints
%% RFC 9000 Section 18.2
-spec validate_transport_params(map()) -> {ok, map()} | {error, term()}.
validate_transport_params(Params) ->
    case validate_transport_param_constraints(Params) of
        ok -> {ok, Params};
        {error, _} = Error -> Error
    end.

%% @doc Check the peer's transport parameters against the RFC 9000 §18.2
%% bounds. Returns `ok' or the offending parameter; the caller decides what
%% to do about it, since a connection defers its close until its own
%% handshake flight has been sent.
-spec validate_transport_param_constraints(map()) -> ok | {error, term()}.
validate_transport_param_constraints(Params) ->
    %% RFC 9000 Section 18.2: active_connection_id_limit MUST be >= 2
    case maps:get(active_connection_id_limit, Params, 2) of
        N when N < 2 ->
            {error, {transport_parameter_error, active_connection_id_limit_too_small, N}};
        _ ->
            validate_stateless_reset_token(Params)
    end.

validate_stateless_reset_token(Params) ->
    %% RFC 9000 Section 18.2: a sequence of 16 bytes
    case maps:get(stateless_reset_token, Params, undefined) of
        Token when is_binary(Token), byte_size(Token) =/= 16 ->
            {error, {transport_parameter_error, stateless_reset_token_size, byte_size(Token)}};
        _ ->
            validate_ack_delay_exponent(Params)
    end.

validate_ack_delay_exponent(Params) ->
    %% RFC 9000 Section 18.2: ack_delay_exponent MUST be <= 20
    case maps:get(ack_delay_exponent, Params, 3) of
        N when N > 20 ->
            {error, {transport_parameter_error, ack_delay_exponent_too_large, N}};
        _ ->
            validate_max_udp_payload_size(Params)
    end.

validate_max_udp_payload_size(Params) ->
    %% RFC 9000 Section 18.2: max_udp_payload_size MUST be >= 1200
    case maps:get(max_udp_payload_size, Params, 65527) of
        N when N < 1200 ->
            {error, {transport_parameter_error, max_udp_payload_size_too_small, N}};
        _ ->
            validate_max_ack_delay(Params)
    end.

validate_max_ack_delay(Params) ->
    %% RFC 9000 Section 18.2: max_ack_delay MUST be < 2^14 (16384)
    case maps:get(max_ack_delay, Params, 25) of
        N when N >= 16384 ->
            {error, {transport_parameter_error, max_ack_delay_too_large, N}};
        _ ->
            validate_min_ack_delay(Params)
    end.

validate_min_ack_delay(Params) ->
    %% draft-ietf-quic-ack-frequency-14 Section 3: min_ack_delay (us) =< max_ack_delay (ms)
    MaxAckDelayUs = maps:get(max_ack_delay, Params, ?DEFAULT_MAX_ACK_DELAY) * 1000,
    case maps:get(min_ack_delay, Params, undefined) of
        N when is_integer(N), N > MaxAckDelayUs ->
            {error, {transport_parameter_error, min_ack_delay_too_large, N}};
        _ ->
            validate_max_streams(Params)
    end.

validate_max_streams(Params) ->
    %% RFC 9000 Section 4.6: no more than 2^60 streams of either type
    case maps:get(initial_max_streams_bidi, Params, 0) of
        Bidi when Bidi > 1 bsl 60 ->
            {error, {transport_parameter_error, initial_max_streams_bidi_too_large, Bidi}};
        _ ->
            case maps:get(initial_max_streams_uni, Params, 0) of
                Uni when Uni > 1 bsl 60 ->
                    {error, {transport_parameter_error, initial_max_streams_uni_too_large, Uni}};
                _ ->
                    ok
            end
    end.

tp_id_to_key(?TP_ORIGINAL_DCID) -> original_dcid;
tp_id_to_key(?TP_MAX_IDLE_TIMEOUT) -> max_idle_timeout;
tp_id_to_key(?TP_STATELESS_RESET_TOKEN) -> stateless_reset_token;
tp_id_to_key(?TP_MAX_UDP_PAYLOAD_SIZE) -> max_udp_payload_size;
tp_id_to_key(?TP_INITIAL_MAX_DATA) -> initial_max_data;
tp_id_to_key(?TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL) -> initial_max_stream_data_bidi_local;
tp_id_to_key(?TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE) -> initial_max_stream_data_bidi_remote;
tp_id_to_key(?TP_INITIAL_MAX_STREAM_DATA_UNI) -> initial_max_stream_data_uni;
tp_id_to_key(?TP_INITIAL_MAX_STREAMS_BIDI) -> initial_max_streams_bidi;
tp_id_to_key(?TP_INITIAL_MAX_STREAMS_UNI) -> initial_max_streams_uni;
tp_id_to_key(?TP_ACK_DELAY_EXPONENT) -> ack_delay_exponent;
tp_id_to_key(?TP_MAX_ACK_DELAY) -> max_ack_delay;
tp_id_to_key(?TP_DISABLE_ACTIVE_MIGRATION) -> disable_active_migration;
tp_id_to_key(?TP_PREFERRED_ADDRESS) -> preferred_address;
tp_id_to_key(?TP_ACTIVE_CONNECTION_ID_LIMIT) -> active_connection_id_limit;
tp_id_to_key(?TP_INITIAL_SCID) -> initial_scid;
tp_id_to_key(?TP_RETRY_SCID) -> retry_scid;
tp_id_to_key(?TP_VERSION_INFORMATION) -> version_information;
tp_id_to_key(?TP_MAX_DATAGRAM_FRAME_SIZE) -> max_datagram_frame_size;
tp_id_to_key(?TP_RESET_STREAM_AT) -> reset_stream_at;
tp_id_to_key(?TP_RESET_STREAM_AT_DRAFT07) -> reset_stream_at_draft07;
tp_id_to_key(?TP_MIN_ACK_DELAY) -> min_ack_delay;
tp_id_to_key(Id) -> {unknown, Id}.

decode_tp_value(?TP_ORIGINAL_DCID, Value) ->
    Value;
decode_tp_value(?TP_VERSION_INFORMATION, <<Chosen:32, Rest/binary>>) when
    Chosen =/= 0, byte_size(Rest) rem 4 =:= 0
->
    %% RFC 9368 Section 4: whole versions, none of them zero.
    Available = [V || <<V:32>> <= Rest],
    case lists:member(0, Available) of
        false -> {Chosen, Available};
        true -> error({transport_parameter_error, version_information})
    end;
decode_tp_value(?TP_VERSION_INFORMATION, _) ->
    error({transport_parameter_error, version_information});
decode_tp_value(?TP_STATELESS_RESET_TOKEN, Value) ->
    Value;
decode_tp_value(?TP_INITIAL_SCID, Value) ->
    Value;
decode_tp_value(?TP_RETRY_SCID, Value) ->
    Value;
decode_tp_value(?TP_DISABLE_ACTIVE_MIGRATION, <<>>) ->
    true;
decode_tp_value(?TP_DISABLE_ACTIVE_MIGRATION, _) ->
    error({transport_parameter_error, disable_active_migration_non_empty});
decode_tp_value(Id, <<>>) when Id =:= ?TP_RESET_STREAM_AT; Id =:= ?TP_RESET_STREAM_AT_DRAFT07 ->
    true;
decode_tp_value(Id, _) when Id =:= ?TP_RESET_STREAM_AT; Id =:= ?TP_RESET_STREAM_AT_DRAFT07 ->
    %% Non-empty value is a TRANSPORT_PARAMETER_ERROR per spec
    error({transport_parameter_error, reset_stream_at_non_empty});
decode_tp_value(?TP_PREFERRED_ADDRESS, Value) ->
    decode_preferred_address(Value);
%% Known integer parameters (varints)
decode_tp_value(Id, Value) when
    Id =:= ?TP_MAX_IDLE_TIMEOUT;
    Id =:= ?TP_MAX_UDP_PAYLOAD_SIZE;
    Id =:= ?TP_INITIAL_MAX_DATA;
    Id =:= ?TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL;
    Id =:= ?TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE;
    Id =:= ?TP_INITIAL_MAX_STREAM_DATA_UNI;
    Id =:= ?TP_INITIAL_MAX_STREAMS_BIDI;
    Id =:= ?TP_INITIAL_MAX_STREAMS_UNI;
    Id =:= ?TP_ACK_DELAY_EXPONENT;
    Id =:= ?TP_MAX_ACK_DELAY;
    Id =:= ?TP_ACTIVE_CONNECTION_ID_LIMIT;
    Id =:= ?TP_MAX_DATAGRAM_FRAME_SIZE;
    Id =:= ?TP_MIN_ACK_DELAY
->
    %% Known integer parameters are varints, filling the value exactly
    {Int, <<>>} = quic_varint:decode(Value),
    Int.

%% @doc Decode preferred_address transport parameter (RFC 9000 Section 18.2).
%% Format:
%%   IPv4 address:     4 bytes
%%   IPv4 port:        2 bytes
%%   IPv6 address:    16 bytes
%%   IPv6 port:        2 bytes
%%   CID length:       1 byte
%%   Connection ID:    variable (0-20 bytes)
%%   Stateless reset: 16 bytes
-spec decode_preferred_address(binary()) -> #preferred_address{}.
decode_preferred_address(<<
    IPv4_A:8,
    IPv4_B:8,
    IPv4_C:8,
    IPv4_D:8,
    IPv4Port:16,
    IPv6_1:16,
    IPv6_2:16,
    IPv6_3:16,
    IPv6_4:16,
    IPv6_5:16,
    IPv6_6:16,
    IPv6_7:16,
    IPv6_8:16,
    IPv6Port:16,
    CIDLen:8,
    CID:CIDLen/binary,
    StatelessResetToken:16/binary
>>) when CIDLen > 0, CIDLen =< 20 ->
    %% RFC 9000 Section 18.2: never a zero-length connection ID
    %% Parse IPv4 - zero address means not present
    {IPv4Addr, IPv4PortVal} =
        case {IPv4_A, IPv4_B, IPv4_C, IPv4_D, IPv4Port} of
            {0, 0, 0, 0, 0} -> {undefined, undefined};
            _ -> {{IPv4_A, IPv4_B, IPv4_C, IPv4_D}, IPv4Port}
        end,
    %% Parse IPv6 - zero address means not present
    {IPv6Addr, IPv6PortVal} =
        case {IPv6_1, IPv6_2, IPv6_3, IPv6_4, IPv6_5, IPv6_6, IPv6_7, IPv6_8, IPv6Port} of
            {0, 0, 0, 0, 0, 0, 0, 0, 0} -> {undefined, undefined};
            _ -> {{IPv6_1, IPv6_2, IPv6_3, IPv6_4, IPv6_5, IPv6_6, IPv6_7, IPv6_8}, IPv6Port}
        end,
    #preferred_address{
        ipv4_addr = IPv4Addr,
        ipv4_port = IPv4PortVal,
        ipv6_addr = IPv6Addr,
        ipv6_port = IPv6PortVal,
        cid = CID,
        stateless_reset_token = StatelessResetToken
    }.

%% @doc Encode preferred_address transport parameter (RFC 9000 Section 18.2).
-spec encode_preferred_address(#preferred_address{}) -> binary().
encode_preferred_address(#preferred_address{
    ipv4_addr = IPv4Addr,
    ipv4_port = IPv4Port,
    ipv6_addr = IPv6Addr,
    ipv6_port = IPv6Port,
    cid = CID,
    stateless_reset_token = Token
}) ->
    %% Encode IPv4 (zeros if not present)
    IPv4Bin =
        case IPv4Addr of
            {A, B, C, D} -> <<A, B, C, D, IPv4Port:16>>;
            undefined -> <<0, 0, 0, 0, 0:16>>
        end,
    %% Encode IPv6 (zeros if not present)
    IPv6Bin =
        case IPv6Addr of
            {V1, V2, V3, V4, V5, V6, V7, V8} ->
                <<V1:16, V2:16, V3:16, V4:16, V5:16, V6:16, V7:16, V8:16, IPv6Port:16>>;
            undefined ->
                <<0:128, 0:16>>
        end,
    CIDLen = byte_size(CID),
    <<IPv4Bin/binary, IPv6Bin/binary, CIDLen:8, CID/binary, Token/binary>>.

%%====================================================================
%% TLS Message Framing
%%====================================================================

%% @doc Encode a TLS handshake message with type and length.
-spec encode_handshake_message(non_neg_integer(), binary()) -> binary().
encode_handshake_message(Type, Body) ->
    Length = byte_size(Body),
    <<Type:8, Length:24, Body/binary>>.

%% @doc Decode a TLS handshake message.
%% Returns {Type, Body, Rest} or {error, Reason}.
-spec decode_handshake_message(binary()) ->
    {ok, {non_neg_integer(), binary()}, binary()}
    | {error, term()}.
decode_handshake_message(<<Type:8, Length:24, Body:Length/binary, Rest/binary>>) ->
    {ok, {Type, Body}, Rest};
decode_handshake_message(<<_Type:8, Length:24, Data/binary>>) when byte_size(Data) < Length ->
    {error, incomplete};
%% Fewer than 4 bytes: the message header itself is split across CRYPTO
%% frames. There is no invalid framing at this layer, only insufficient
%% data; malformed content is rejected by the per-message parsers.
decode_handshake_message(_) ->
    {error, incomplete}.

%%====================================================================
%% Internal Functions
%%====================================================================

encode_extension(Type, Data) ->
    <<Type:16, (byte_size(Data)):16, Data/binary>>.

parse_extensions(Data) ->
    case parse_extensions_ordered(Data) of
        {ok, Ordered} ->
            {ok, maps:from_list([{T, D} || {T, D, _Off, _Sz} <- Ordered])};
        Error ->
            Error
    end.

%% @doc Parse an extensions blob preserving order and byte offsets.
%% Returns [{Type, Data, ByteOffset, ByteSize}] where ByteOffset is the
%% position of `Type' within `Data'. Rejects duplicate extension types
%% per RFC 9846 §4.3 with {error, {duplicate_extension, Type}}; the
%% caller maps that to an illegal_parameter alert.
-spec parse_extensions_ordered(binary()) ->
    {ok, [{non_neg_integer(), binary(), non_neg_integer(), non_neg_integer()}]}
    | {error, term()}.
parse_extensions_ordered(Data) ->
    parse_extensions_ordered(Data, 0, [], #{}).

parse_extensions_ordered(<<>>, _Off, Acc, _Seen) ->
    {ok, lists:reverse(Acc)};
parse_extensions_ordered(<<Type:16, Len:16, ExtData:Len/binary, Rest/binary>>, Off, Acc, Seen) ->
    case maps:is_key(Type, Seen) of
        true ->
            {error, {duplicate_extension, Type}};
        false ->
            Entry = {Type, ExtData, Off, 4 + Len},
            parse_extensions_ordered(
                Rest, Off + 4 + Len, [Entry | Acc], maps:put(Type, true, Seen)
            )
    end;
parse_extensions_ordered(<<Type:16, Len:16, Data/binary>>, _Off, _Acc, _Seen) when
    byte_size(Data) < Len
->
    {error, {extension_truncated, Type, Len, byte_size(Data)}};
parse_extensions_ordered(Data, _Off, _Acc, _Seen) when byte_size(Data) < 4 ->
    {error, {extension_header_incomplete, byte_size(Data)}};
parse_extensions_ordered(_, _, _, _) ->
    {error, invalid_extensions}.

%% One KeyShareEntry, nothing after it (RFC 9846 Section 4.3); a share
%% that does not fit its group is an illegal_parameter.
parse_server_key_share(<<Group:16, Len:16, Share:Len/binary>>) when Len > 0 ->
    server_key_share(Group, Share);
parse_server_key_share(_) ->
    {error, decode_error}.

server_key_share(?GROUP_X25519, <<PubKey:32/binary>>) ->
    {ok, {x25519, PubKey}};
server_key_share(?GROUP_SECP256R1, <<PubKey:65/binary>>) ->
    {ok, {secp256r1, PubKey}};
server_key_share(?GROUP_SECP384R1, <<PubKey:97/binary>>) ->
    {ok, {secp384r1, PubKey}};
server_key_share(?GROUP_X25519MLKEM768, <<Share:1120/binary>>) ->
    %% ML-KEM-768 ciphertext (1088) || X25519 public (32)
    {ok, {x25519mlkem768, Share}};
server_key_share(_Group, _Share) ->
    {error, illegal_parameter}.

cipher_from_suite(?TLS_AES_128_GCM_SHA256) -> aes_128_gcm;
cipher_from_suite(?TLS_AES_256_GCM_SHA384) -> aes_256_gcm;
cipher_from_suite(?TLS_CHACHA20_POLY1305_SHA256) -> chacha20_poly1305.

%% @private Encode a single psk_key_exchange_mode byte (RFC 9846 §4.3.9).
encode_psk_mode(psk_ke) -> <<?PSK_KE_MODE_KE:8>>;
encode_psk_mode(psk_dhe_ke) -> <<?PSK_KE_MODE_DHE_KE:8>>.

%%====================================================================
%% Server-side TLS Functions
%%====================================================================

%% @doc Parse a ClientHello message.
%% Returns a map with:
%%   - random: 32-byte client random
%%   - session_id: Legacy session ID
%%   - cipher_suites: List of cipher suites offered
%%   - extensions: Map of extensions
%%   - key_share: Client's public key for key exchange
%%   - server_name: SNI hostname (if present)
%%   - alpn_protocols: List of ALPN protocols (if present)
%%   - transport_params: QUIC transport parameters (if present)
-spec parse_client_hello(binary()) ->
    {ok, map()} | {error, term()}.
parse_client_hello(<<LegacyVersion:16, _/binary>>) when LegacyVersion =/= ?TLS_VERSION_1_2 ->
    %% RFC 9846 Section 4.2.2.
    {error, protocol_version};
parse_client_hello(<<
    % Legacy version
    ?TLS_VERSION_1_2:16,
    Random:32/binary,
    SessionIdLen:8,
    SessionId:SessionIdLen/binary,
    CipherSuitesLen:16,
    CipherSuites:CipherSuitesLen/binary,
    CompressionLen:8,
    Compression:CompressionLen/binary,
    ExtLen:16,
    Extensions:ExtLen/binary
>>) when
    SessionIdLen =< 32, CipherSuitesLen >= 2, CipherSuitesLen rem 2 =:= 0
->
    Ciphers = [Suite || <<Suite:16>> <= CipherSuites],

    %% Parse extensions preserving order so PSK validation can assert
    %% pre_shared_key is the last extension and capture the binders
    %% offset for binder verification.
    case parse_extensions_ordered(Extensions) of
        {ok, OrderedExts} ->
            ExtMap = maps:from_list([{T, D} || {T, D, _Off, _Sz} <- OrderedExts]),

            %% Validate pre_shared_key placement (must be last per RFC 9846 §4.3.11).
            Checks = [
                offered_tls13(ExtMap),
                null_compression(Compression),
                validate_psk_extension_placement(OrderedExts),
                psk_modes_offered(ExtMap)
            ],
            case first_error(Checks) of
                ok ->
                    finalise_client_hello(
                        Random, SessionId, Ciphers, OrderedExts, ExtMap, Extensions
                    );
                {error, _} = Err ->
                    Err
            end;
        {error, Reason} ->
            {error, Reason}
    end;
parse_client_hello(<<
    ?TLS_VERSION_1_2:16,
    _Random:32/binary,
    SessionIdLen:8,
    _SessionId:SessionIdLen/binary,
    CipherSuitesLen:16,
    _CipherSuites:CipherSuitesLen/binary,
    CompressionLen:8,
    _Compression:CompressionLen/binary
>>) ->
    %% No extensions, so no supported_versions: an older ClientHello
    %% (RFC 9846 Section 4.2.2, RFC 9001 Section 4.2).
    {error, protocol_version};
parse_client_hello(_) ->
    {error, decode_error}.

%% @doc Build a ServerHello message.
%% Options:
%%   - random: Server random (32 bytes, generated if not provided)
%%   - session_id: Legacy session ID to echo
%%   - cipher_suite: Selected cipher suite
%%   - key_share: Server's public key
-spec build_server_hello(map()) -> {binary(), binary()}.
build_server_hello(Opts) ->
    %% Generate server random
    Random = maps:get(random, Opts, crypto:strong_rand_bytes(32)),

    %% Echo session ID from client
    SessionId = maps:get(session_id, Opts, <<>>),
    SessionIdLen = byte_size(SessionId),

    %% Selected cipher suite
    CipherSuite = maps:get(cipher_suite, Opts, ?TLS_AES_128_GCM_SHA256),

    %% Generate ECDHE key pair if not provided
    {PubKey, PrivKey} =
        case maps:find(key_pair, Opts) of
            {ok, {Pub, Priv}} -> {Pub, Priv};
            error -> crypto:generate_key(ecdh, x25519)
        end,

    %% Build extensions
    Extensions = build_server_hello_extensions(PubKey, Opts),
    ExtLen = byte_size(Extensions),

    %% Build ServerHello
    ServerHello = <<
        % Legacy version (TLS 1.2)
        ?TLS_VERSION_1_2:16,
        Random:32/binary,
        SessionIdLen:8,
        SessionId/binary,
        CipherSuite:16,
        % Legacy compression method (null)
        0:8,
        ExtLen:16,
        Extensions/binary
    >>,

    %% Wrap with handshake header
    Message = encode_handshake_message(?TLS_SERVER_HELLO, ServerHello),
    {Message, PrivKey}.

%% @doc Build a HelloRetryRequest (RFC 9846 §4.2.4). Wire-encoded as
%% a ServerHello with the HRR sentinel random; its key_share carries
%% only the selected group (no public key). Echoes the client's
%% legacy_session_id and the negotiated cipher suite.
-spec build_hello_retry_request(binary(), non_neg_integer(), atom()) -> binary().
build_hello_retry_request(SessionId, CipherSuite, SelectedGroup) ->
    SessionIdLen = byte_size(SessionId),
    SupportedVersions = encode_extension(
        ?EXT_SUPPORTED_VERSIONS,
        <<?TLS_VERSION_1_3:16>>
    ),
    KeyShare = encode_extension(
        ?EXT_KEY_SHARE,
        <<(group_to_code(SelectedGroup)):16>>
    ),
    Extensions = <<SupportedVersions/binary, KeyShare/binary>>,
    Body = <<
        ?TLS_VERSION_1_2:16,
        (?TLS_HRR_RANDOM)/binary,
        SessionIdLen:8,
        SessionId/binary,
        CipherSuite:16,
        0:8,
        (byte_size(Extensions)):16,
        Extensions/binary
    >>,
    encode_handshake_message(?TLS_SERVER_HELLO, Body).

%% @doc Build EncryptedExtensions message.
%% Options:
%%   - alpn: Selected ALPN protocol
%%   - transport_params: QUIC transport parameters
-spec build_encrypted_extensions(map()) -> binary().
build_encrypted_extensions(Opts) ->
    Extensions = build_encrypted_extensions_list(Opts),
    ExtLen = byte_size(Extensions),
    Body = <<ExtLen:16, Extensions/binary>>,
    encode_handshake_message(?TLS_ENCRYPTED_EXTENSIONS, Body).

%% @doc Build Certificate message.
%% Certs is a list of DER-encoded certificates (server cert first).
-spec build_certificate(binary(), [binary()]) -> binary().
build_certificate(Context, Certs) ->
    CertList = build_cert_list(Certs),
    CertListLen = byte_size(CertList),
    ContextLen = byte_size(Context),
    Body = <<ContextLen:8, Context/binary, CertListLen:24, CertList/binary>>,
    encode_handshake_message(?TLS_CERTIFICATE, Body).

%% @doc Build CertificateVerify message.
%% PrivateKey is the server's private key.
%% TranscriptHash is the hash of all handshake messages up to (not including) CertificateVerify.
-spec build_certificate_verify(non_neg_integer(), crypto:key_id(), binary()) -> binary().
build_certificate_verify(SignatureAlgorithm, PrivateKey, TranscriptHash) ->
    %% Build the content to sign
    %% RFC 9846 Section 4.5.2:
    %% Content = 64 spaces + "TLS 1.3, server CertificateVerify" + 0x00 + TranscriptHash
    Spaces = binary:copy(<<32>>, 64),
    ContextString = <<"TLS 1.3, server CertificateVerify">>,
    Content = <<Spaces/binary, ContextString/binary, 0, TranscriptHash/binary>>,

    %% Sign with the appropriate algorithm
    {SigAlg, HashAlg, SignOpts} = get_signature_params(SignatureAlgorithm),
    CryptoKey = convert_private_key(SigAlg, PrivateKey),
    Signature = crypto:sign(SigAlg, HashAlg, Content, CryptoKey, SignOpts),

    SigLen = byte_size(Signature),
    Body = <<SignatureAlgorithm:16, SigLen:16, Signature/binary>>,
    encode_handshake_message(?TLS_CERTIFICATE_VERIFY, Body).

%%====================================================================
%% Server-side Internal Functions
%%====================================================================

parse_client_key_shares(<<Len:16, Data:Len/binary>>) ->
    parse_key_share_entries(Data, []);
parse_client_key_shares(_) ->
    error.

parse_key_share_entries(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
parse_key_share_entries(<<Group:16, Len:16, KeyData:Len/binary, Rest/binary>>, Acc) when Len > 0 ->
    parse_key_share_entries(Rest, [{Group, KeyData} | Acc]);
parse_key_share_entries(_, _Acc) ->
    error.

%% RFC 6066 Section 3: the host_name entry of a non-empty list.
parse_server_name_ext(<<Len:16, Data:Len/binary>>) when Len > 0 ->
    parse_server_name_list(Data, undefined);
parse_server_name_ext(_) ->
    error.

parse_server_name_list(<<>>, Name) ->
    {ok, Name};
parse_server_name_list(<<0:8, NameLen:16, Name:NameLen/binary, Rest/binary>>, undefined) when
    NameLen > 0
->
    parse_server_name_list(Rest, Name);
parse_server_name_list(<<_Type:8, NameLen:16, _:NameLen/binary, Rest/binary>>, Name) when
    NameLen > 0
->
    parse_server_name_list(Rest, Name);
parse_server_name_list(_, _Name) ->
    error.

%% RFC 7301 Section 3.1: a non-empty list of non-empty names.
parse_alpn_ext(<<Len:16, Data:Len/binary>>) when Len > 0 ->
    parse_alpn_list(Data, []);
parse_alpn_ext(_) ->
    error.

parse_alpn_list(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
parse_alpn_list(<<Len:8, Proto:Len/binary, Rest/binary>>, Acc) when Len > 0 ->
    parse_alpn_list(Rest, [Proto | Acc]);
parse_alpn_list(_, _Acc) ->
    error.

%% Parse pre_shared_key extension from ClientHello
%% RFC 9846 Section 4.3.11
%% Returns: #{identities => [{Ticket, ObfuscatedAge}], binders => [Binder]}
parse_pre_shared_key_ext(
    <<IdentitiesLen:16, IdentitiesData:IdentitiesLen/binary, BindersLen:16,
        BindersData:BindersLen/binary>>
) ->
    case {parse_psk_identities(IdentitiesData, []), parse_psk_binders(BindersData, [])} of
        {{ok, [_ | _] = Identities}, {ok, [_ | _] = Binders}} when
            length(Identities) =:= length(Binders)
        ->
            {ok, #{identities => Identities, binders => Binders}};
        {{ok, [_ | _]}, {ok, [_ | _]}} ->
            %% There is one binder for each identity.
            {error, illegal_parameter};
        _ ->
            error
    end;
parse_pre_shared_key_ext(_) ->
    error.

%% RFC 9846 Section 4.2.2: exactly the null compression method.
null_compression(<<0>>) -> ok;
null_compression(_) -> {error, illegal_parameter}.

first_error([]) -> ok;
first_error([ok | Rest]) -> first_error(Rest);
first_error([Error | _]) -> Error.

%% RFC 9846 Sections 4.3.9 and 9.2: a PSK comes with the modes it may
%% be used in.
psk_modes_offered(#{?EXT_PRE_SHARED_KEY := _} = ExtMap) when
    not is_map_key(?EXT_PSK_KEY_EXCHANGE_MODES, ExtMap)
->
    {error, missing_extension};
psk_modes_offered(_ExtMap) ->
    ok.

%% RFC 9846 Section 4.3.1: QUIC is TLS 1.3 only (RFC 9001 Section 4.2),
%% so supported_versions has to offer 0x0304.
offered_tls13(ExtMap) ->
    case maps:find(?EXT_SUPPORTED_VERSIONS, ExtMap) of
        {ok, <<Len:8, Versions:Len/binary>>} when Len >= 2, (Len rem 2) =:= 0 ->
            case lists:member(?TLS_VERSION_1_3, [V || <<V:16>> <= Versions]) of
                true -> ok;
                false -> {error, protocol_version}
            end;
        {ok, _} ->
            {error, decode_error};
        error ->
            {error, protocol_version}
    end.

%% @private
%% Reject ClientHellos where pre_shared_key is not the final extension
%% (RFC 9846 §4.3.11). Mapping `{error, psk_not_last}` to an
%% illegal_parameter alert is the caller's responsibility.
validate_psk_extension_placement(OrderedExts) ->
    case lists:reverse(OrderedExts) of
        [] ->
            ok;
        [{Last, _, _, _} | RestRev] ->
            case lists:keyfind(?EXT_PRE_SHARED_KEY, 1, RestRev) of
                false when Last =:= ?EXT_PRE_SHARED_KEY -> ok;
                false -> ok;
                _Found -> {error, psk_not_last}
            end
    end.

%% @private
%% Continue building the ClientHello map once extension order has
%% been validated. Captures the binders-section offset *within the
%% extensions blob* so the caller can compute the truncated
%% ClientHello for binder verification.
finalise_client_hello(Random, SessionId, Ciphers, OrderedExts, ExtMap, ExtBlob) ->
    Specs = [
        {key_share, ?EXT_KEY_SHARE, fun parse_client_key_shares/1, undefined},
        {server_name, ?EXT_SERVER_NAME, fun parse_server_name_ext/1, undefined},
        {alpn_protocols, ?EXT_ALPN, fun parse_alpn_ext/1, []},
        {pre_shared_key, ?EXT_PRE_SHARED_KEY, fun parse_pre_shared_key_ext/1, undefined},
        {psk_key_exchange_modes, ?EXT_PSK_KEY_EXCHANGE_MODES, fun parse_psk_modes_ext/1, []},
        {supported_groups, ?EXT_SUPPORTED_GROUPS, fun parse_supported_groups_ext/1, []},
        {signature_algorithms, ?EXT_SIGNATURE_ALGORITHMS, fun parse_signature_algorithms_ext/1, []},
        {early_data, ?EXT_EARLY_DATA, fun empty_ext/1, false}
    ],
    case decode_extensions(Specs, ExtMap) of
        {ok, Decoded} ->
            {TransportParams, TPStatus} = transport_params_ext(ExtMap),
            %% Binders-section offset within the extension data of the PSK
            %% extension, plus the absolute offset within ExtBlob. The
            %% caller combines these with the handshake-message header to
            %% truncate the ClientHello for binder verification.
            PskBinders = psk_binders_offset(OrderedExts, ExtBlob),
            {ok, Decoded#{
                random => Random,
                session_id => SessionId,
                cipher_suites => Ciphers,
                extensions => ExtMap,
                ordered_extensions => OrderedExts,
                transport_params => TransportParams,
                transport_params_status => TPStatus,
                psk_binders => PskBinders
            }};
        {error, _} = Error ->
            Error
    end.

%% Decode the extensions Specs names, each with its parser, into a map
%% keyed as Specs says, Default for one that is absent. An extension
%% with data left over, or that does not fit its structure, is a
%% decode_error (RFC 9846 Section 4.3).
decode_extensions(Specs, ExtMap) ->
    decode_extensions(Specs, ExtMap, #{}).

decode_extensions([], _ExtMap, Acc) ->
    {ok, Acc};
decode_extensions([{Key, Type, Parse, Default} | Rest], ExtMap, Acc) ->
    case maps:find(Type, ExtMap) of
        error ->
            decode_extensions(Rest, ExtMap, Acc#{Key => Default});
        {ok, Data} ->
            case Parse(Data) of
                {ok, Value} -> decode_extensions(Rest, ExtMap, Acc#{Key => Value});
                {error, _} = Error -> Error;
                error -> {error, decode_error}
            end
    end.

%% An extension whose data is empty, such as early_data in a ClientHello
%% or EncryptedExtensions (RFC 9846 Section 4.3.10).
empty_ext(<<>>) -> {ok, true};
empty_ext(_) -> error.

%% A list of two-byte codes: an even, non-empty length.
u16_list(<<Len:16, Codes:Len/binary>>) when Len > 0, Len rem 2 =:= 0 ->
    {ok, [C || <<C:16>> <= Codes]};
u16_list(_) ->
    error.

%% @private Parse supported_groups (RFC 9846 §4.3.7) into recognised
%% group atoms; unknown codes are dropped (they can't be selected).
parse_supported_groups_ext(Data) ->
    case u16_list(Data) of
        {ok, Codes} -> {ok, [code_to_group(C) || C <- Codes, code_to_group(C) =/= unknown]};
        error -> error
    end.

%% @private Parse signature_algorithms (RFC 9846 §4.3.3) into the
%% list of wire codes (integers) in the order offered.
parse_signature_algorithms_ext(Data) ->
    u16_list(Data).

%% @private Named-group wire code to atom (unknown -> unknown).
code_to_group(?GROUP_X25519) -> x25519;
code_to_group(?GROUP_SECP256R1) -> secp256r1;
code_to_group(?GROUP_SECP384R1) -> secp384r1;
code_to_group(?GROUP_X25519MLKEM768) -> x25519mlkem768;
code_to_group(_) -> unknown.

%% @private
%% Parse the psk_key_exchange_modes extension into a list of atoms.
%% RFC 9846 §4.3.9: <<Len:8, Modes:Len/binary>>.
parse_psk_modes_ext(<<Len:8, Modes:Len/binary>>) when Len > 0 ->
    {ok, [decode_psk_mode(M) || <<M:8>> <= Modes]};
parse_psk_modes_ext(_) ->
    error.

decode_psk_mode(?PSK_KE_MODE_KE) -> psk_ke;
decode_psk_mode(?PSK_KE_MODE_DHE_KE) -> psk_dhe_ke;
decode_psk_mode(Other) -> {unknown, Other}.

%% @private
%% Locate the pre_shared_key extension and compute the offset (within
%% the extensions blob) of the binders-length field. Returns a map
%% `#{ext_offset, binders_offset, binders_size}` or `undefined' if no
%% PSK was offered.
psk_binders_offset(OrderedExts, _ExtBlob) ->
    case lists:keyfind(?EXT_PRE_SHARED_KEY, 1, OrderedExts) of
        false ->
            undefined;
        {?EXT_PRE_SHARED_KEY, PskData, ExtOffset, _ExtSize} ->
            %% PskData = <<IdentitiesLen:16, Identities..., BindersLen:16, Binders...>>
            case PskData of
                <<IdentitiesLen:16, _Identities:IdentitiesLen/binary, BindersLen:16,
                    _Binders:BindersLen/binary>> ->
                    %% Header of pre_shared_key extension is type(2)+len(2) = 4 bytes,
                    %% so the binders-length field sits at:
                    %%   ext_offset (start of type:16) + 4 (skip header)
                    %%                                 + 2 (skip IdentitiesLen:16)
                    %%                                 + IdentitiesLen
                    BindersOff = ExtOffset + 4 + 2 + IdentitiesLen,
                    BindersTotal = 2 + BindersLen,
                    #{
                        ext_offset => ExtOffset,
                        binders_offset => BindersOff,
                        binders_size => BindersTotal
                    };
                _ ->
                    undefined
            end
    end.

%% @doc Select a PSK from a ClientHello and verify the binder.
%%
%% `ClientHelloMap' is the result of `parse_client_hello/1'.
%% `FullHandshakeMsg' is the raw 4-byte-headered handshake bytes for
%%   ClientHello (msg_type + length + body) — needed to compute the
%%   truncated ClientHello hash for binder verification.
%% `Known' is what `quic_tls_negotiation:known_external_psk/2' found.
%% `ServerModes' is the list of psk_key_exchange modes the server is
%%   willing to negotiate (defaults to `[psk_dhe_ke]`).
%% `Cipher' is the suite the server selected. An external PSK is
%%   SHA-256 (RFC 9846 Section 4.3.11), so it is only taken with a
%%   SHA-256 suite.
%% `Prefix' is the transcript before this ClientHello: empty, or
%%   message_hash(CH1) and the HelloRetryRequest (RFC 9846 Section 4.3.11.2).
%%
%% Returns:
%%   `{ok, #{identity_idx => N, secret => Secret, mode => Mode}}` on
%%   successful selection (identity found, binder verified, modes
%%   compatible);
%%   `none' when the client didn't offer pre_shared_key OR offered
%%   identities don't match local config OR no compatible mode
%%   (caller falls through to cert path or sends
%%   unknown_psk_identity);
%%   `{error, bad_binder}` when an identity matched but the binder
%%   didn't verify — caller MUST send decrypt_error (no cert fallback).
-spec select_psk(
    map(), binary(), binary(), {ok, map()} | none, [psk_dhe_ke | psk_ke], atom()
) ->
    {ok, map()} | none | {error, bad_binder}.
select_psk(_CH, _Prefix, _FullMsg, none, _ServerModes, _Cipher) ->
    none;
select_psk(_CH, _Prefix, _FullMsg, _Known, _ServerModes, aes_256_gcm) ->
    none;
select_psk(
    #{
        pre_shared_key := #{binders := Binders},
        psk_key_exchange_modes := ClientModes,
        psk_binders := PskBindersInfo
    },
    Prefix,
    FullHandshakeMsg,
    {ok, #{identity_idx := Idx, secret := Secret} = Known},
    ServerModes,
    Cipher
) when Idx < length(Binders) ->
    case mode_intersection(ClientModes, ServerModes) of
        [] ->
            none;
        [SelectedMode | _] ->
            TruncatedHash = truncated_client_hello_hash(
                Prefix, FullHandshakeMsg, PskBindersInfo, Cipher
            ),
            Binder = lists:nth(Idx + 1, Binders),
            case verify_psk_binder(Secret, Cipher, TruncatedHash, Binder) of
                true -> {ok, Known#{mode => SelectedMode}};
                %% A known identity with a bad binder is fatal, no cert fallback.
                false -> {error, bad_binder}
            end
    end;
select_psk(_, _, _, _, _, _) ->
    none.

mode_intersection(Client, Server) ->
    [M || M <- Client, lists:member(M, Server)].

%% @private
%% Slice the full handshake bytes down to the truncated ClientHello
%% and compute its transcript hash.
truncated_client_hello_hash(
    Prefix, FullHandshakeMsg, #{binders_offset := BindersOffInExt}, Cipher
) ->
    %% Handshake header = 4 bytes (msg_type:8, length:24).
    %% After that comes the body: legacy_version(2) + random(32) +
    %% session_id(1+N) + cipher_suites(2+N) + compression(1+N) +
    %% extensions(2+N). The binders offset is relative to the start
    %% of the extensions blob, so we need the absolute offset within
    %% FullHandshakeMsg.
    <<_MsgType:8, _Len:24, Body/binary>> = FullHandshakeMsg,
    ExtBlobOffsetInBody = extensions_offset_in_body(Body),
    AbsoluteBindersOff = 4 + ExtBlobOffsetInBody + BindersOffInExt,
    %% RFC 9846 §4.3.11.2: keep every length field (including the
    %% handshake-message length) at its final post-binder value; only the
    %% binder bytes are removed. FullHandshakeMsg already carries the
    %% full-length header, so hash its prefix as-is without rewrapping.
    <<TruncatedBytes:AbsoluteBindersOff/binary, _/binary>> = FullHandshakeMsg,
    quic_crypto:transcript_hash(Cipher, <<Prefix/binary, TruncatedBytes/binary>>).

%% @private — find where the extensions blob starts within a
%% ClientHello body.
extensions_offset_in_body(
    <<_LegacyVersion:16, _Random:32/binary, SessionIdLen:8, _SessionId:SessionIdLen/binary,
        CipherSuitesLen:16, _CipherSuites:CipherSuitesLen/binary, CompressionLen:8,
        _Compression:CompressionLen/binary, _ExtLen:16, _/binary>>
) ->
    2 + 32 + 1 + SessionIdLen + 2 + CipherSuitesLen + 1 + CompressionLen + 2.

verify_psk_binder(Secret, Cipher, TruncatedHash, OfferedBinder) ->
    EarlySecret = quic_crypto:derive_early_secret(Cipher, Secret),
    Expected = quic_crypto:compute_psk_binder(
        Cipher, EarlySecret, TruncatedHash, external
    ),
    hash_equals(Expected, OfferedBinder).

%% @doc Verify a resumption PSK binder against a parsed ClientHello.
%% `Secret' is the resumption PSK, `PskBindersInfo' is the `psk_binders'
%% map from `parse_client_hello/1', and `OfferedBinder' is the binder the
%% client sent. `Prefix' is as for select_psk/6. Uses the "res binder"
%% label (RFC 9846 §4.3.11.2).
-spec verify_resumption_binder(binary(), atom(), binary(), binary(), map(), binary()) ->
    boolean().
verify_resumption_binder(
    Secret, Cipher, Prefix, FullClientHello, PskBindersInfo, OfferedBinder
) when
    is_map(PskBindersInfo)
->
    TruncatedHash = truncated_client_hello_hash(
        Prefix, FullClientHello, PskBindersInfo, Cipher
    ),
    EarlySecret = quic_crypto:derive_early_secret(Cipher, Secret),
    Expected = quic_crypto:compute_psk_binder(
        Cipher, EarlySecret, TruncatedHash, resumption
    ),
    hash_equals(Expected, OfferedBinder);
verify_resumption_binder(_Secret, _Cipher, _Prefix, _FullClientHello, _PskBindersInfo, _Binder) ->
    %% Missing binder offset info — cannot verify, fail closed.
    false.

parse_psk_identities(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
parse_psk_identities(
    <<IdentityLen:16, Identity:IdentityLen/binary, ObfuscatedAge:32, Rest/binary>>, Acc
) when IdentityLen > 0 ->
    parse_psk_identities(Rest, [{Identity, ObfuscatedAge} | Acc]);
parse_psk_identities(_, _Acc) ->
    error.

%% PskBinderEntry<32..255> (RFC 9846 Section 4.3.11).
parse_psk_binders(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
parse_psk_binders(<<BinderLen:8, Binder:BinderLen/binary, Rest/binary>>, Acc) when
    BinderLen >= 32
->
    parse_psk_binders(Rest, [Binder | Acc]);
parse_psk_binders(_, _Acc) ->
    error.

build_server_hello_extensions(PubKey, Opts) ->
    %% Supported versions extension (mandatory for TLS 1.3)
    SupportedVersions = encode_extension(?EXT_SUPPORTED_VERSIONS, <<?TLS_VERSION_1_3:16>>),

    %% Key share extension — included for psk_dhe_ke and standard
    %% handshakes; omitted for psk_ke (PSK-only, no DHE per RFC 9846
    %% §4.3.9).
    KeyShare =
        case maps:get(selected_psk_mode, Opts, undefined) of
            psk_ke ->
                <<>>;
            _ ->
                Group = maps:get(key_share_group, Opts, x25519),
                encode_extension(
                    ?EXT_KEY_SHARE,
                    <<(group_to_code(Group)):16, (byte_size(PubKey)):16, PubKey/binary>>
                )
        end,

    %% pre_shared_key extension echo when a PSK was selected
    %% (RFC 9846 §4.3.11: ServerHello carries just selected_identity).
    PskExt =
        case maps:find(selected_psk_identity, Opts) of
            {ok, Idx} when is_integer(Idx) ->
                encode_extension(?EXT_PRE_SHARED_KEY, <<Idx:16>>);
            _ ->
                <<>>
        end,

    <<SupportedVersions/binary, KeyShare/binary, PskExt/binary>>.

build_encrypted_extensions_list(Opts) ->
    %% ALPN extension (if ALPN was negotiated)
    ALPNExt =
        case maps:find(alpn, Opts) of
            {ok, ALPN} when is_binary(ALPN), byte_size(ALPN) > 0 ->
                ALPNLen = byte_size(ALPN),
                encode_extension(?EXT_ALPN, <<(ALPNLen + 1):16, ALPNLen:8, ALPN/binary>>);
            _ ->
                <<>>
        end,

    %% QUIC transport parameters
    TPExt =
        case maps:find(transport_params, Opts) of
            {ok, TP} when map_size(TP) > 0 ->
                TPData = encode_transport_params(TP),
                encode_extension(?EXT_QUIC_TRANSPORT_PARAMS, TPData);
            _ ->
                <<>>
        end,

    %% Early data indication (RFC 9846 Section 4.3.10)
    %% When server accepts early data, include empty early_data extension
    EarlyDataExt =
        case maps:get(early_data, Opts, false) of
            true ->
                encode_extension(?EXT_EARLY_DATA, <<>>);
            false ->
                <<>>
        end,

    <<ALPNExt/binary, TPExt/binary, EarlyDataExt/binary>>.

build_cert_list([]) ->
    <<>>;
build_cert_list([Cert | Rest]) ->
    CertLen = byte_size(Cert),
    RestCerts = build_cert_list(Rest),
    %% Each cert entry: cert_data<1..2^24-1> extensions<0..2^16-1>
    <<CertLen:24, Cert/binary, 0:16, RestCerts/binary>>.

get_signature_params(?SIG_RSA_PSS_RSAE_SHA256) ->
    {rsa, sha256, [{rsa_padding, rsa_pkcs1_pss_padding}, {rsa_pss_saltlen, -1}]};
get_signature_params(?SIG_RSA_PSS_RSAE_SHA384) ->
    {rsa, sha384, [{rsa_padding, rsa_pkcs1_pss_padding}, {rsa_pss_saltlen, -1}]};
get_signature_params(?SIG_RSA_PSS_RSAE_SHA512) ->
    {rsa, sha512, [{rsa_padding, rsa_pkcs1_pss_padding}, {rsa_pss_saltlen, -1}]};
get_signature_params(?SIG_ECDSA_SECP256R1_SHA256) ->
    {ecdsa, sha256, []};
get_signature_params(?SIG_ECDSA_SECP384R1_SHA384) ->
    {ecdsa, sha384, []};
get_signature_params(?SIG_ED25519) ->
    %% EdDSA pre-hashes internally; no separate hash and no padding.
    %% The curve atom rides in the key list (see convert_private_key).
    {eddsa, none, []};
get_signature_params(Scheme) ->
    %% No silent fallback — an unsupported scheme must fail loudly
    %% rather than sign/verify with the wrong algorithm.
    error({unsupported_signature_scheme, Scheme}).

%% Convert private key to format expected by crypto:sign
convert_private_key(
    ecdsa, {'ECPrivateKey', _, PrivKeyBin, {namedCurve, {1, 2, 840, 10045, 3, 1, 7}}, _, _}
) ->
    %% secp256r1 / P-256
    [PrivKeyBin, secp256r1];
convert_private_key(ecdsa, {'ECPrivateKey', _, PrivKeyBin, {namedCurve, {1, 3, 132, 0, 34}}, _, _}) ->
    %% secp384r1 / P-384
    [PrivKeyBin, secp384r1];
convert_private_key(ecdsa, {'ECPrivateKey', _, PrivKeyBin, _, _, _}) ->
    %% Default EC curve
    [PrivKeyBin, secp256r1];
convert_private_key(rsa, {'RSAPrivateKey', _, N, E, D, _P, _Q, _Dp, _Dq, _Qi, _}) ->
    %% crypto:sign expects [E, N, D] list format for RSA
    [E, N, D];
convert_private_key(rsa, Key) when is_list(Key) ->
    %% Already in list format
    Key;
convert_private_key(eddsa, {ed_pri, ed25519, _Pub, Priv}) ->
    %% crypto:sign(eddsa, none, Msg, [PrivKeyBin, ed25519])
    [Priv, ed25519];
convert_private_key(eddsa, {'ECPrivateKey', _, PrivKeyBin, {namedCurve, {1, 3, 101, 112}}, _, _}) ->
    [PrivKeyBin, ed25519];
convert_private_key(_, Key) ->
    Key.

%%====================================================================
%% Client Certificate Support (Mutual TLS)
%%====================================================================

%% @doc Build a CertificateRequest message (RFC 9846 §4.4.2) with the
%% default advertised signature schemes.
-spec build_certificate_request(binary()) -> binary().
build_certificate_request(Context) ->
    build_certificate_request(Context, [
        ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ed25519
    ]).

%% @doc Build a CertificateRequest advertising the given signature
%% schemes (RFC 9846 §4.4.2; signature_algorithms is required).
-spec build_certificate_request(binary(), [atom()]) -> binary().
build_certificate_request(Context, SigAlgAtoms) ->
    SigAlgs = iolist_to_binary([<<(sig_alg_to_code(A)):16>> || A <- SigAlgAtoms]),
    SigAlgsLen = byte_size(SigAlgs),
    SigAlgsExt =
        <<?EXT_SIGNATURE_ALGORITHMS:16, (SigAlgsLen + 2):16, SigAlgsLen:16, SigAlgs/binary>>,
    ExtLen = byte_size(SigAlgsExt),
    ContextLen = byte_size(Context),
    Body = <<ContextLen:8, Context/binary, ExtLen:16, SigAlgsExt/binary>>,
    encode_handshake_message(?TLS_CERTIFICATE_REQUEST, Body).

%% @doc Parse a CertificateRequest message. Returns the context and
%% the advertised signature_algorithms (wire codes) so an mTLS client
%% can pick a compatible CertificateVerify scheme.
-spec parse_certificate_request(binary()) -> {ok, map()} | {error, term()}.
parse_certificate_request(
    <<ContextLen:8, Context:ContextLen/binary, ExtLen:16, Extensions:ExtLen/binary>>
) ->
    case parse_extensions(Extensions) of
        {ok, #{?EXT_SIGNATURE_ALGORITHMS := SaData}} ->
            case parse_signature_algorithms_ext(SaData) of
                {ok, SigAlgs} -> {ok, #{context => Context, signature_algorithms => SigAlgs}};
                error -> {error, decode_error}
            end;
        {ok, _} ->
            %% RFC 9846 Section 4.4.2: signature_algorithms is required.
            {error, missing_extension};
        Error ->
            Error
    end;
parse_certificate_request(_) ->
    {error, decode_error}.

%% @doc Build a CertificateVerify message for client (RFC 9846 Section 4.5.2).
%% Uses "TLS 1.3, client CertificateVerify" context string.
-spec build_certificate_verify_client(non_neg_integer(), term(), binary()) -> binary().
build_certificate_verify_client(SignatureAlgorithm, PrivateKey, TranscriptHash) ->
    %% RFC 9846 Section 4.5.2: Client uses different context string
    Spaces = binary:copy(<<32>>, 64),
    ContextString = <<"TLS 1.3, client CertificateVerify">>,
    Content = <<Spaces/binary, ContextString/binary, 0, TranscriptHash/binary>>,

    {SigAlg, HashAlg, SignOpts} = get_signature_params(SignatureAlgorithm),
    CryptoKey = convert_private_key(SigAlg, PrivateKey),
    Signature = crypto:sign(SigAlg, HashAlg, Content, CryptoKey, SignOpts),

    SigLen = byte_size(Signature),
    Body = <<SignatureAlgorithm:16, SigLen:16, Signature/binary>>,
    encode_handshake_message(?TLS_CERTIFICATE_VERIFY, Body).

%% @doc Verify CertificateVerify signature.
%% Role is 'client' or 'server' - determines context string.
-spec verify_certificate_verify(binary(), binary(), binary(), client | server) -> boolean().
verify_certificate_verify(Body, PeerCertDER, TranscriptHash, Role) ->
    case parse_certificate_verify(Body) of
        {ok, #{algorithm := Algorithm, signature := Signature}} ->
            case extract_public_key_for_verify(PeerCertDER, Algorithm) of
                {ok, PublicKey} ->
                    %% Build content that was signed
                    Spaces = binary:copy(<<32>>, 64),
                    ContextString =
                        case Role of
                            client -> <<"TLS 1.3, client CertificateVerify">>;
                            server -> <<"TLS 1.3, server CertificateVerify">>
                        end,
                    Content = <<Spaces/binary, ContextString/binary, 0, TranscriptHash/binary>>,

                    %% Verify signature
                    {SigAlg, HashAlg, VerifyOpts} = get_signature_params(Algorithm),
                    try
                        crypto:verify(SigAlg, HashAlg, Content, Signature, PublicKey, VerifyOpts)
                    catch
                        _:_ -> false
                    end;
                {error, _} ->
                    false
            end;
        {error, _} ->
            false
    end.

%% @doc Extract public key from DER certificate and convert to crypto:verify format.
-spec extract_public_key_for_verify(binary(), non_neg_integer()) ->
    {ok, term()} | {error, term()}.
extract_public_key_for_verify(CertDER, Algorithm) ->
    try
        OTPCert = public_key:pkix_decode_cert(CertDER, otp),
        TBSCert = OTPCert#'OTPCertificate'.tbsCertificate,
        SubjectPKInfo = TBSCert#'OTPTBSCertificate'.subjectPublicKeyInfo,
        convert_public_key_for_verify(SubjectPKInfo, Algorithm)
    catch
        _:Reason -> {error, Reason}
    end.

%% Convert public key info to format expected by crypto:verify/6
convert_public_key_for_verify(
    #'OTPSubjectPublicKeyInfo'{
        algorithm = #'PublicKeyAlgorithm'{algorithm = ?'id-ecPublicKey', parameters = Params},
        subjectPublicKey = #'ECPoint'{point = ECPoint}
    },
    Algorithm
) ->
    case {Params, Algorithm} of
        {{namedCurve, ?'secp256r1'}, ?SIG_ECDSA_SECP256R1_SHA256} -> {ok, [ECPoint, secp256r1]};
        {{namedCurve, ?'secp384r1'}, ?SIG_ECDSA_SECP384R1_SHA384} -> {ok, [ECPoint, secp384r1]};
        _ -> {error, unsupported_key_type}
    end;
convert_public_key_for_verify(
    #'OTPSubjectPublicKeyInfo'{
        algorithm = #'PublicKeyAlgorithm'{algorithm = ?'rsaEncryption'},
        subjectPublicKey = #'RSAPublicKey'{modulus = N, publicExponent = E}
    },
    Algorithm
) when
    Algorithm =:= ?SIG_RSA_PSS_RSAE_SHA256;
    Algorithm =:= ?SIG_RSA_PSS_RSAE_SHA384;
    Algorithm =:= ?SIG_RSA_PSS_RSAE_SHA512
->
    %% RSA: [E, N]
    {ok, [E, N]};
convert_public_key_for_verify(
    #'OTPSubjectPublicKeyInfo'{
        algorithm = #'PublicKeyAlgorithm'{algorithm = {1, 3, 101, 112}},
        subjectPublicKey = #'ECPoint'{point = PubKey}
    },
    ?SIG_ED25519
) ->
    %% Ed25519 (OID 1.3.101.112): OTP wraps the 32-byte public key in
    %% an ECPoint.
    {ok, [PubKey, ed25519]};
convert_public_key_for_verify(
    #'OTPSubjectPublicKeyInfo'{
        algorithm = #'PublicKeyAlgorithm'{algorithm = {1, 3, 101, 112}},
        subjectPublicKey = PubKey
    },
    ?SIG_ED25519
) when is_binary(PubKey) ->
    {ok, [PubKey, ed25519]};
convert_public_key_for_verify(_, _) ->
    {error, unsupported_key_type}.
