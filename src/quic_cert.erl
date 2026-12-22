%%% -*- erlang -*-
%%%
%%% Server certificate validation for QUIC clients.
%%%
%%% Performs the checks RFC 9846 requires of a client after it receives
%%% the server's Certificate message: chain validation against a set of
%%% trust anchors (§4.5.1.3), what the certificate may be used for
%%% (§4.5.1.2, RFC 5280 §4.2.1.12) and identity (hostname) matching
%%% (RFC 9525). A server checks a client certificate the same way, less
%%% the name. Signature verification of CertificateVerify is handled in
%%% `quic_tls:verify_certificate_verify/4'.

-module(quic_cert).

-include_lib("public_key/include/public_key.hrl").

-export([verify_hostname/2]).
-export([validate_server/4, validate_client/3, cacerts_from_file/1, resolve_cacerts/1]).
-export([not_after/1, requests_client_cert/1, check_client_auth/1, host_address/1, dns_name/1]).

-define(MAX_PATH_LENGTH, 10).

%% Certificates taken from the peer. More than a path can hold, since
%% servers send certificates above it.
-define(MAX_CHAIN_LENGTH, 32).

%% Paths validated before giving up. Each can cost a signature check per
%% certificate.
-define(MAX_VALIDATIONS, 32).

%% 1970-01-01T00:00:00Z in gregorian seconds.
-define(UNIX_EPOCH, 62167219200).

%% @doc Validate a server's certificate chain and identity.
%%
%% `Leaf' is the server's end-entity certificate (DER). `Intermediates'
%% are the remaining certificates sent by the peer (DER), in the
%% leaf-to-root order they arrive on the wire. `CaCerts' are the trust
%% anchors as a DER list, or `undefined' to use the OS trust store.
%% `ServerName' is the expected identity (binary hostname or IP literal),
%% or `undefined' to skip the hostname check.
-spec validate_server(
    binary() | undefined,
    [binary()],
    [binary()] | undefined,
    binary() | undefined
) -> ok | {error, term()}.
validate_server(undefined, _Intermediates, _CaCerts, _ServerName) ->
    {error, no_certificate};
validate_server(Leaf, Intermediates, CaCerts, ServerName) when is_binary(Leaf) ->
    Anchors = trust_anchors(CaCerts),
    case verify_chain(Leaf, Intermediates, Anchors) of
        ok ->
            case verify_usage(Leaf, server, Anchors) of
                ok -> verify_hostname(Leaf, ServerName);
                {error, _} = Error -> Error
            end;
        {error, _} = Error ->
            Error
    end.

%% @doc Validate a client's certificate chain (mutual TLS, RFC 9846 §4.5.1.3).
%%
%% Same trust-anchor chain validation as {@link validate_server/4}, but with no
%% identity/hostname check: a client certificate is not bound to a server name,
%% and the peer's application identity is established separately (e.g. from the
%% certificate subject plus an out-of-band token). `Leaf' is the client's
%% end-entity certificate (DER), `Intermediates' the rest of the chain in
%% wire (leaf-to-root) order, and `CaCerts' the trust anchors (DER list, or
%% `undefined' for the OS trust store).
-spec validate_client(binary() | undefined, [binary()], [binary()] | undefined) ->
    ok | {error, term()}.
validate_client(undefined, _Intermediates, _CaCerts) ->
    {error, no_certificate};
validate_client(Leaf, Intermediates, CaCerts) when is_binary(Leaf) ->
    Anchors = trust_anchors(CaCerts),
    case verify_chain(Leaf, Intermediates, Anchors) of
        ok -> verify_usage(Leaf, client, Anchors);
        {error, _} = Error -> Error
    end.

%% @doc When a certificate's validity ends, in seconds of Unix time.
-spec not_after(binary()) -> {ok, integer()} | error.
not_after(Cert) ->
    try
        #'OTPCertificate'{tbsCertificate = #'OTPTBSCertificate'{validity = Validity}} =
            public_key:pkix_decode_cert(Cert, otp),
        {ok, unix_time(Validity#'Validity'.notAfter)}
    catch
        _:_ -> error
    end.

%% RFC 5280 Section 4.1.2.5: a two-digit year of 50 or more is in the
%% 20th century.
unix_time({utcTime, [Y1, Y2 | _] = Time}) when [Y1, Y2] >= "50" ->
    unix_time({generalTime, "19" ++ Time});
unix_time({utcTime, Time}) ->
    unix_time({generalTime, "20" ++ Time});
unix_time({generalTime, Time}) ->
    {ok, [Y, Mo, D, H, Mi, S], "Z"} = io_lib:fread("~4d~2d~2d~2d~2d~2d", Time),
    calendar:datetime_to_gregorian_seconds({{Y, Mo, D}, {H, Mi, S}}) - ?UNIX_EPOCH.

%% @doc Whether a server with these options asks the client for a
%% certificate: `verify' (`true' or `verify_peer') asks and accepts a
%% client without one; `require_client_cert' asks and refuses one
%% without.
-spec requests_client_cert(map()) -> boolean().
requests_client_cert(Opts) ->
    case {maps:get(verify, Opts, false), maps:get(require_client_cert, Opts, false)} of
        {_, true} -> true;
        {Verify, _} -> lists:member(Verify, [true, verify_peer])
    end.

%% @doc Check, where a server starts, the options that decide about client
%% certificates. A value that is not one of those documented would ask for
%% none, and so would `fail_if_no_peer_cert', which is `ssl''s name for
%% `require_client_cert'. A listener asking for client certificates also
%% needs trust anchors to check them against: without `cacerts' or
%% `cacertfile' every client certificate would be checked against the OS
%% store, so any publicly issued one would authenticate.
-spec check_client_auth(map()) -> ok | {error, term()}.
check_client_auth(Opts) ->
    Anchors =
        case maps:get(cacerts, Opts, undefined) of
            [_ | _] -> true;
            _ -> maps:get(cacertfile, Opts, undefined) =/= undefined
        end,
    Known = lists:member(
        maps:get(verify, Opts, false), [true, false, verify_peer, verify_none, none]
    ),
    case {Opts, maps:get(fail_if_no_peer_cert, Opts, false)} of
        {#{verify := _}, _} when not Known ->
            {error, {bad_option, verify}};
        {#{require_client_cert := Require}, _} when not is_boolean(Require) ->
            {error, {bad_option, require_client_cert}};
        {_, false} ->
            case requests_client_cert(Opts) andalso not Anchors of
                true -> {error, client_auth_needs_cacerts};
                false -> ok
            end;
        {_, _} ->
            {error, {bad_option, {fail_if_no_peer_cert, use_require_client_cert}}}
    end.

%% @doc Turn a `cacertfile' option into the DER `cacerts' the rest of the
%% library takes.
%%
%% Called once where a connection or server starts, so the file is read
%% once and a bad path fails the call that named it. An explicit
%% `cacerts' is what the caller already resolved, so it wins; one set to
%% `undefined' is no `cacerts' at all.
-spec resolve_cacerts(map()) -> {ok, map()} | {error, term()}.
resolve_cacerts(Opts) ->
    case {maps:get(cacerts, Opts, undefined), maps:get(cacertfile, Opts, undefined)} of
        {undefined, undefined} ->
            {ok, Opts};
        {undefined, File} ->
            case cacerts_from_file(File) of
                {ok, Ders} -> {ok, Opts#{cacerts => Ders}};
                {error, _} = Error -> Error
            end;
        {_CaCerts, _} ->
            {ok, Opts}
    end.

%% @doc Read trust anchors from a PEM file as DER.
%%
%% A bundle yields every certificate in it. A file that cannot be read,
%% or that holds no certificate, is an error rather than an empty list:
%% empty anchors mean trust nothing, which fails every later handshake
%% with a reason that says nothing about the file.
-spec cacerts_from_file(file:name_all()) ->
    {ok, [public_key:der_encoded()]} | {error, {cacertfile, file:name_all(), term()}}.
cacerts_from_file(File) ->
    case file:read_file(File) of
        {ok, Pem} ->
            case certificates(Pem) of
                [] -> {error, {cacertfile, File, no_certificates}};
                Ders -> {ok, Ders}
            end;
        {error, Reason} ->
            {error, {cacertfile, File, Reason}}
    end.

certificates(Pem) ->
    try
        [Der || {'Certificate', Der, not_encrypted} <- public_key:pem_decode(Pem)]
    catch
        _:_ -> []
    end.

%%====================================================================
%% Chain validation
%%====================================================================

%% Trust anchors as `#cert{}' records, decoded once. `cacerts_get/0'
%% returns those already; one that does not decode anchors nothing.
trust_anchors(undefined) ->
    lists:flatmap(fun decoded_cert/1, safe_cacerts_get());
trust_anchors(CaCerts) when is_list(CaCerts) ->
    lists:flatmap(fun decoded_cert/1, CaCerts).

safe_cacerts_get() ->
    try
        public_key:cacerts_get()
    catch
        _:_ -> []
    end.

decoded_cert(#cert{} = Cert) ->
    [Cert];
decoded_cert(Der) when is_binary(Der) ->
    try
        [#cert{der = Der, otp = public_key:pkix_decode_cert(Der, otp)}]
    catch
        _:_ -> []
    end.

verify_chain(_Leaf, _Intermediates, []) ->
    {error, no_trust_anchors};
verify_chain(_Leaf, Intermediates, _Anchors) when length(Intermediates) >= ?MAX_CHAIN_LENGTH ->
    {error, {bad_cert, max_path_length_reached}};
verify_chain(Leaf, Intermediates, Anchors) ->
    %% `pkix_path_validation/3' wants the path ordered from the cert
    %% issued by the anchor down to the leaf; the wire order is the
    %% reverse (leaf first).
    Path = lists:reverse([path_cert(C) || C <- [Leaf | Intermediates]]),
    case candidate_anchorings(Path, Anchors) of
        [] -> {error, unknown_ca};
        Candidates -> try_anchorings(lists:sublist(Candidates, ?MAX_VALIDATIONS), undefined)
    end.

%% A certificate that does not decode stays in the path as sent: it has
%% no issuer, and fails the validation of any path it is part of.
path_cert(Der) ->
    case decoded_cert(Der) of
        [Cert] -> Cert;
        [] -> Der
    end.

%% Every `{Anchor, SubPath}' pairing, highest anchorable cert first. The
%% head is the pairing the single-anchor lookup would have chosen (lets
%% the server send extra or cross-signed certs above the cert that
%% actually chains); the tail anchors lower in the served chain, or at a
%% different trust anchor for the same cert. An anchor that is not a CA
%% anchors only a path that is the anchor itself.
candidate_anchorings([], _Anchors) ->
    [];
candidate_anchorings([Cert | Rest] = SubPath, Anchors) ->
    [
        {Anchor, SubPath}
     || Anchor <- Anchors,
        is_issuer(Cert, Anchor),
        is_anchor_itself(SubPath, Anchor) orelse may_issue(Anchor)
    ] ++
        candidate_anchorings(Rest, Anchors).

%% The first anchoring that validates wins. Two failures say that the
%% anchor may be the wrong one, and the search goes on:
%%
%% An expired cert, as OTP's
%% `ssl_certificate:find_cross_sign_root_paths/4': an expired cross-signed
%% root (e.g. Let's Encrypt ISRG Root X2 cross-signed by the expired X1)
%% is dropped for a still-valid trust anchor with the same key, reached
%% lower in the chain. Recovery only moves the anchor; an expired leaf or
%% intermediate stays in every remaining sub-path, so it still fails as
%% `cert_expired'.
%%
%% A signature the anchor's key does not verify: anchors are found by
%% name, and a CA keeps its name when it changes its key.
%%
%% Failed is the failure to report when none validates. An expiry
%% stands; a bad signature gives way to what another anchor says.
try_anchorings([], Failed) ->
    {error, {bad_cert, Failed}};
try_anchorings([Candidate | Rest], Failed0) ->
    case validate_path(Candidate) of
        ok ->
            ok;
        {error, Reason} ->
            Failed = failure(Failed0, Reason),
            case Failed =:= cert_expired orelse is_wrong_key(Failed) of
                true -> try_anchorings(Rest, Failed);
                false -> {error, {bad_cert, Failed}}
            end
    end.

failure(cert_expired, _Reason) ->
    cert_expired;
failure(Failed, Reason) ->
    case {is_expiry(Reason), is_wrong_key(Reason)} of
        {true, _} -> cert_expired;
        {false, true} when Failed =/= undefined -> Failed;
        _ -> Reason
    end.

validate_path({#cert{der = Anchor}, SubPath}) ->
    try
        public_key:pkix_path_validation(
            Anchor, SubPath, [{max_path_length, ?MAX_PATH_LENGTH}]
        )
    of
        {ok, _} -> ok;
        {error, {bad_cert, Reason}} -> {error, Reason}
    catch
        _:_ -> {error, validation_failed}
    end.

is_expiry(cert_expired) -> true;
is_expiry(root_cert_expired) -> true;
is_expiry(_) -> false.

%% public_key can raise on a signature of another kind than the key.
is_wrong_key(invalid_signature) -> true;
is_wrong_key(validation_failed) -> true;
is_wrong_key(_) -> false.

%% A self-signed cert is its own issuer, which covers self-signed leaves
%% supplied as anchors.
is_issuer(#cert{otp = Cert}, #cert{otp = Anchor}) ->
    try
        public_key:pkix_is_issuer(Cert, Anchor)
    catch
        _:_ -> false
    end;
is_issuer(_Undecodable, _Anchor) ->
    false.

is_anchor_itself([#cert{der = Der}], #cert{der = Der}) -> true;
is_anchor_itself(_SubPath, _Anchor) -> false.

%% RFC 5280 Sections 4.2.1.3 and 4.2.1.9: only a CA certificate, with
%% keyCertSign when it has a Key Usage, signs certificates.
may_issue(#cert{otp = Anchor}) ->
    Extensions = extensions(Anchor),
    case extension(?'id-ce-basicConstraints', Extensions) of
        #'BasicConstraints'{cA = true} ->
            case extension(?'id-ce-keyUsage', Extensions) of
                none -> true;
                Usage -> lists:member(keyCertSign, Usage)
            end;
        _ ->
            false
    end.

%%====================================================================
%% Key usage
%%====================================================================

%% What the leaf may be used for. Its Key Usage, when present, must allow
%% signatures (RFC 9846 Section 4.5.1.2), and its Extended Key Usage, when
%% present, the role it authenticates (RFC 5280 Section 4.2.1.12). A leaf
%% listed among the trust anchors was trusted as it is, so is taken as
%% configured.
verify_usage(Leaf, Role, Anchors) ->
    case lists:keymember(Leaf, #cert.der, Anchors) of
        true -> ok;
        false -> verify_usage(Role, leaf_extensions(Leaf))
    end.

verify_usage(Role, Extensions) ->
    case allows_signing(Extensions) of
        false -> {error, {bad_cert, key_usage}};
        true -> allows_role(Role, Extensions)
    end.

allows_signing(Extensions) ->
    case extension(?'id-ce-keyUsage', Extensions) of
        none -> true;
        Usage -> lists:member(digitalSignature, Usage)
    end.

allows_role(Role, Extensions) ->
    case extension(?'id-ce-extKeyUsage', Extensions) of
        none ->
            ok;
        Purposes ->
            case
                lists:member(role_purpose(Role), Purposes) orelse
                    lists:member(?'anyExtendedKeyUsage', Purposes)
            of
                true -> ok;
                false -> {error, {bad_cert, {extended_key_usage, role_name(Role)}}}
            end
    end.

role_purpose(server) -> ?'id-kp-serverAuth';
role_purpose(client) -> ?'id-kp-clientAuth'.

role_name(server) -> server_auth;
role_name(client) -> client_auth.

leaf_extensions(Leaf) ->
    extensions(public_key:pkix_decode_cert(Leaf, otp)).

extensions(#'OTPCertificate'{tbsCertificate = #'OTPTBSCertificate'{extensions = Extensions}}) ->
    case Extensions of
        asn1_NOVALUE -> [];
        _ -> Extensions
    end.

extension(Id, Extensions) ->
    case lists:keyfind(Id, #'Extension'.extnID, Extensions) of
        #'Extension'{extnValue = Value} -> Value;
        false -> none
    end.

%%====================================================================
%% Hostname validation
%%====================================================================

%% @doc Whether a certificate names a host (binary hostname or IP
%% literal) in its subjectAltName, by the rules of RFC 9525.
-spec verify_hostname(binary(), binary() | undefined) ->
    ok | {error, {hostname_mismatch, binary()}}.
verify_hostname(_Leaf, undefined) ->
    ok;
verify_hostname(Leaf, ServerName) when is_binary(ServerName) ->
    RefId =
        case host_address(ServerName) of
            {ok, IP} -> {ip, IP};
            error -> dns_reference(ServerName)
        end,
    case (RefId =/= error) andalso has_san_id(Leaf) andalso safe_verify_hostname(Leaf, RefId) of
        true -> ok;
        false -> {error, {hostname_mismatch, ServerName}}
    end.

%% RFC 9525 Section 6.3: a reference name is matched in its A-label
%% form. A name that is not a valid host name matches nothing.
dns_reference(ServerName) ->
    case dns_name(ServerName) of
        {ok, Name} -> {dns_id, binary_to_list(Name)};
        error -> error
    end.

%% @doc A host name as matched against certificates and sent as SNI:
%% without a trailing dot, internationalized labels as A-labels (UTS 46
%% mapping, STD3 rules). `error' when the result is not a host name
%% (labels of 1 to 63 letters, digits, `-' or `_', at most 253 octets)
%% or is an IP address.
-spec dns_name(binary()) -> {ok, binary()} | error.
dns_name(ServerName) when is_binary(ServerName) ->
    case unicode:characters_to_list(ServerName) of
        Name0 when is_list(Name0) ->
            Name = drop_trailing_dot(Name0),
            Encoded =
                case is_ascii(Name) of
                    true -> {ok, Name};
                    false -> encode_idn(Name)
                end,
            case Encoded of
                {ok, Ascii} ->
                    case is_host_name(Ascii) of
                        true -> {ok, list_to_binary(Ascii)};
                        false -> error
                    end;
                error ->
                    error
            end;
        _ ->
            error
    end.

drop_trailing_dot(Name) ->
    case lists:reverse(Name) of
        [$. | Rest] -> lists:reverse(Rest);
        _ -> Name
    end.

encode_idn(Name) ->
    try idna:encode(Name, [uts46, {std3_rules, true}]) of
        ALabels when is_list(ALabels) -> {ok, ALabels}
    catch
        _:_ -> error
    end.

%% An address with a trailing dot ("127.0.0.1.") is not a host name.
is_host_name(Name) ->
    length(Name) =< 253 andalso
        lists:all(fun is_host_label/1, string:split(Name, ".", all)) andalso
        host_address(Name) =:= error.

is_host_label(Label) ->
    Label =/= [] andalso length(Label) =< 63 andalso lists:all(fun is_label_char/1, Label).

is_label_char(C) when C >= $a, C =< $z -> true;
is_label_char(C) when C >= $A, C =< $Z -> true;
is_label_char(C) when C >= $0, C =< $9 -> true;
is_label_char($-) -> true;
is_label_char($_) -> true;
is_label_char(_) -> false.

is_ascii(Name) ->
    lists:all(fun(C) -> is_integer(C) andalso C >= 0 andalso C < 128 end, Name).

%% @doc The address a host or server name gives as an IP literal, bare
%% or in brackets (`[::1]'), with or without an IPv6 zone ID; `error'
%% for a hostname.
-spec host_address(binary() | string()) -> {ok, inet:ip_address()} | error.
host_address(Host) when is_binary(Host) ->
    host_address(binary_to_list(Host));
host_address(Host) when is_list(Host) ->
    Literal = strip_brackets(Host),
    case inet:parse_address(Literal) of
        {ok, IP} -> {ok, IP};
        {error, _} -> zoned_ipv6_address(Literal)
    end.

%% inet:parse_address/1 takes a zone ID on link-local addresses only.
zoned_ipv6_address(Literal) ->
    case string:split(Literal, "%") of
        [Addr, [_ | _]] ->
            case inet:parse_ipv6strict_address(Addr) of
                {ok, IP} -> {ok, IP};
                {error, _} -> error
            end;
        _ ->
            error
    end.

strip_brackets([$[ | Rest]) ->
    case lists:reverse(Rest) of
        [$] | RevInner] -> lists:reverse(RevInner);
        _ -> [$[ | Rest]
    end;
strip_brackets(Host) ->
    Host.

%% RFC 9525 Section 2: the subject CN never identifies a service, so a
%% leaf without a DNS-ID or IP-ID in subjectAltName matches no name.
has_san_id(Leaf) ->
    try public_key:pkix_decode_cert(Leaf, otp) of
        #'OTPCertificate'{tbsCertificate = #'OTPTBSCertificate'{extensions = Exts}} ->
            lists:any(fun is_san_id/1, san_entries(Exts))
    catch
        _:_ -> false
    end.

san_entries(Exts) when is_list(Exts) ->
    case lists:keyfind(?'id-ce-subjectAltName', #'Extension'.extnID, Exts) of
        #'Extension'{extnValue = Names} when is_list(Names) -> Names;
        _ -> []
    end;
san_entries(_) ->
    [].

is_san_id({dNSName, _}) -> true;
is_san_id({iPAddress, _}) -> true;
is_san_id(_) -> false.

safe_verify_hostname(Leaf, RefId) ->
    try
        public_key:pkix_verify_hostname(Leaf, [RefId], [{match_fun, fun match_id/2}])
    catch
        _:_ -> false
    end.

%% DNS-IDs follow RFC 9525 Section 6.3; IP-IDs use OTP's octet-exact
%% comparison (Section 6.4); nothing else matches.
match_id({dns_id, Ref}, {dNSName, Presented}) ->
    match_dns_id(Ref, Presented);
match_id({ip, _}, {iPAddress, _}) ->
    default;
match_id(_, _) ->
    false.

match_dns_id(Ref, Presented) when is_list(Ref), is_list(Presented) ->
    is_ascii(Presented) andalso match_ascii_dns_id(Ref, Presented);
match_dns_id(_, _) ->
    false.

match_ascii_dns_id(Ref, Presented) ->
    RefLabels = string:split(lower_ascii(Ref), ".", all),
    case string:split(lower_ascii(Presented), ".", all) of
        ["*" | Rest] ->
            match_wildcard(RefLabels, Rest);
        Labels ->
            not lists:member($*, Presented) andalso Labels =:= RefLabels
    end.

%% A wildcard is the whole leftmost label and stands for exactly one
%% non-empty label of the reference identifier; a bare `*' names no domain.
match_wildcard(_RefLabels, []) ->
    false;
match_wildcard([First | RefRest], Rest) ->
    First =/= "" andalso
        not lists:member($*, First) andalso
        not lists:member($*, lists:append(Rest)) andalso
        RefRest =:= Rest.

lower_ascii(S) ->
    [lower_char(C) || C <- S].

lower_char(C) when C >= $A, C =< $Z -> C + ($a - $A);
lower_char(C) -> C.
