%%% -*- erlang -*-
%%%
%%% The scheme a peer signs its CertificateVerify with has to be one the
%%% receiver offered in signature_algorithms. A scheme the library
%%% supports but `signature_algs' left out was accepted on both sides.

-module(quic_cert_verify_offered_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(HASH, crypto:hash(sha256, <<>>)).

offered_test() ->
    Offered = fun(Code, SigAlgs) ->
        quic_connection:cert_verify_scheme_offered(Code, #state{
            cfg = #conn_cfg{tls_sig_algs = SigAlgs}
        })
    end,
    ?assert(Offered(?SIG_ED25519, [ed25519])),
    ?assertNot(Offered(?SIG_ECDSA_SECP256R1_SHA256, [ed25519])),
    ?assertNot(Offered(16#0a0a, [ed25519])),
    %% No list configured: the default offer.
    ?assert(Offered(?SIG_ECDSA_SECP256R1_SHA256, undefined)),
    ?assertNot(Offered(?SIG_ECDSA_SECP384R1_SHA384, undefined)).

%% A valid signature from the server's key, in a scheme the client left
%% out of its offer.
client_refuses_a_scheme_it_did_not_offer_test() ->
    {Cert, Body} = signed(server),
    S = handle(Body, peer(client, awaiting_certificate_verify, Cert, [ed25519])),
    ?assertEqual({tls_alert, ?TLS_ALERT_ILLEGAL_PARAMETER}, S#state.close_reason).

client_accepts_a_scheme_it_offered_test() ->
    {Cert, Body} = signed(server),
    S = handle(
        Body, peer(client, awaiting_certificate_verify, Cert, [ecdsa_secp256r1_sha256])
    ),
    ?assertEqual(awaiting_finished, (S#state.hs)#hs.tls_state).

server_refuses_a_scheme_it_did_not_request_test() ->
    {Cert, Body} = signed(client),
    S = handle(Body, peer(server, awaiting_client_cert_verify, Cert, [ed25519])),
    ?assertMatch({tls_alert, _}, S#state.close_reason).

server_accepts_a_scheme_it_requested_test() ->
    {Cert, Body} = signed(client),
    S = handle(
        Body, peer(server, awaiting_client_cert_verify, Cert, [ecdsa_secp256r1_sha256])
    ),
    ?assertEqual(awaiting_client_finished, (S#state.hs)#hs.tls_state).

handle(Body, State) ->
    Msg = <<?TLS_CERTIFICATE_VERIFY, (byte_size(Body)):24, Body/binary>>,
    quic_connection:process_tls_message(handshake, ?TLS_CERTIFICATE_VERIFY, Body, Msg, State).

%% An endpoint waiting for its peer's CertificateVerify, with the
%% peer's certificate in hand and an empty transcript.
peer(Role, TlsState, Cert, SigAlgs) ->
    #state{cfg = Cfg, hs = Hs} =
        S = quic_connection_test_support:with_keys_and_socket(
            quic_connection_test_support:state_for_role(Role)
        ),
    S#state{
        owner = self(),
        cfg = Cfg#conn_cfg{tls_sig_algs = SigAlgs, verify = false},
        hs = Hs#hs{tls_state = TlsState, tls_transcript = <<>>, peer_cert = Cert}
    }.

%% A P-256 certificate and a CertificateVerify body its key signed, as
%% Role sends it.
signed(Role) ->
    #{cert := Cert, key := Key} =
        public_key:pkix_test_root_cert("offered scheme", [{key, {namedCurve, secp256r1}}]),
    Context =
        case Role of
            server -> <<"TLS 1.3, server CertificateVerify">>;
            client -> <<"TLS 1.3, client CertificateVerify">>
        end,
    Content = <<(binary:copy(<<32>>, 64))/binary, Context/binary, 0, (?HASH)/binary>>,
    Sig = public_key:sign(Content, sha256, Key),
    {Cert, <<?SIG_ECDSA_SECP256R1_SHA256:16, (byte_size(Sig)):16, Sig/binary>>}.
