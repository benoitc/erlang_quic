%%% -*- erlang -*-
%%%
%%% RFC 9000 §8.1.3: servers MUST treat NEW_TOKEN as PROTOCOL_VIOLATION;
%%% clients accept and (for now) discard.

-module(quic_new_token_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

server_rejects_new_token_with_protocol_violation_test() ->
    %% RFC 9000 §19.7: a server MUST treat receipt of a NEW_TOKEN frame as
    %% a connection error of type PROTOCOL_VIOLATION.
    S0 = quic_connection_test_support:state_for_role(server),
    S1 = quic_connection:process_frame(app, {new_token, <<"opaque">>}, S0),
    ?assertMatch(
        {transport, ?QUIC_PROTOCOL_VIOLATION, <<"NEW_TOKEN received by server">>},
        quic_connection_test_support:close_reason(S1)
    ).

client_caches_new_token_keyed_by_remote_addr_test() ->
    application:ensure_all_started(quic),
    ok = quic_token_cache:clear(),
    Addr = {{127, 0, 0, 1}, 4433},
    S0 = quic_connection_test_support:state_for_client(Addr),
    S1 = quic_connection:process_frame(app, {new_token, <<"tok">>}, S0),
    ?assertEqual(S0, S1),
    ?assertEqual({ok, <<"tok">>}, quic_token_cache:take(Addr)).

%% RFC 9000 Section 8.1: a token stands for an address the client has
%% shown it receives at.
server_issues_new_token_on_a_validated_address_test() ->
    S0 = token_server(idle),
    S1 = quic_connection:maybe_send_new_token(S0),
    ?assertEqual(next_pn(S0) + 1, next_pn(S1)).

server_issues_no_new_token_while_the_address_is_being_validated_test() ->
    S0 = token_server(validating_peer),
    S1 = quic_connection:maybe_send_new_token(S0),
    ?assertEqual(next_pn(S0), next_pn(S1)).

token_server(MigrationState) ->
    #state{cfg = Cfg, mig = Mig} =
        S = quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>),
    S#state{
        cfg = Cfg#conn_cfg{stateless_reset_secret = secret()},
        mig = Mig#mig{migration_state = MigrationState}
    }.

next_pn(#state{pn_app = #pn_space{next_pn = PN}}) -> PN.

%%====================================================================
%% Server-side Initial-token validation
%%====================================================================

secret() -> <<"another-32-byte-secret-for-tests">>.

server_accepts_valid_new_token_test() ->
    Addr = {{127, 0, 0, 1}, 4433},
    ODCID = <<1, 2, 3, 4, 5, 6, 7, 8>>,
    Token = quic_address_token:encode_new_token(
        secret(), Addr, erlang:system_time(millisecond)
    ),
    S = quic_connection_test_support:state_for_server(Addr, secret(), ODCID),
    ?assertEqual(validated, quic_connection:maybe_validate_initial_token(Token, S)).

server_accepts_valid_retry_token_test() ->
    Addr = {{127, 0, 0, 1}, 4433},
    ODCID = <<1, 2, 3, 4, 5, 6, 7, 8>>,
    Token = quic_address_token:encode_retry(
        secret(), Addr, ODCID, erlang:system_time(millisecond)
    ),
    S = quic_connection_test_support:state_for_server(Addr, secret(), ODCID),
    ?assertEqual(validated, quic_connection:maybe_validate_initial_token(Token, S)).

server_rejects_token_from_wrong_address_test() ->
    ClientAddr = {{10, 0, 0, 1}, 51234},
    AttackerAddr = {{192, 168, 1, 99}, 51234},
    Token = quic_address_token:encode_new_token(
        secret(), ClientAddr, erlang:system_time(millisecond)
    ),
    S = quic_connection_test_support:state_for_server(AttackerAddr, secret(), <<>>),
    ?assertMatch(
        {error, address_mismatch, _},
        quic_connection:maybe_validate_initial_token(Token, S)
    ).

server_rejects_expired_retry_token_test() ->
    Addr = {{127, 0, 0, 1}, 4433},
    ODCID = <<1, 2, 3, 4>>,
    Long = erlang:system_time(millisecond) - 60 * 60 * 1000,
    Token = quic_address_token:encode_retry(secret(), Addr, ODCID, Long),
    S = quic_connection_test_support:state_for_server(Addr, secret(), ODCID),
    ?assertEqual(
        {error, token_expired},
        quic_connection:maybe_validate_initial_token(Token, S)
    ).

%% RFC 9000 §7.3: the retry token carries the original DCID for the
%% transport param; it is not matched against the connection's DCID, so a
%% valid token is accepted even when they differ.
server_accepts_retry_token_regardless_of_odcid_test() ->
    Addr = {{127, 0, 0, 1}, 4433},
    Token = quic_address_token:encode_retry(
        secret(), Addr, <<1, 2, 3>>, erlang:system_time(millisecond)
    ),
    S = quic_connection_test_support:state_for_server(Addr, secret(), <<9, 9, 9>>),
    ?assertEqual(validated, quic_connection:maybe_validate_initial_token(Token, S)).

server_without_secret_skips_validation_test() ->
    Addr = {{127, 0, 0, 1}, 4433},
    S = quic_connection_test_support:state_for_server(Addr, undefined, <<>>),
    ?assertEqual(
        no_token, quic_connection:maybe_validate_initial_token(<<"anything">>, S)
    ).

empty_token_returns_no_token_test() ->
    Addr = {{127, 0, 0, 1}, 4433},
    S = quic_connection_test_support:state_for_server(Addr, secret(), <<>>),
    ?assertEqual(no_token, quic_connection:maybe_validate_initial_token(<<>>, S)).
