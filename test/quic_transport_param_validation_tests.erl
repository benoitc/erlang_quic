%%% -*- erlang -*-
%%%
%%% Transport parameters RFC 9000 Sections 7.3, 7.4 and 18.2 and RFC 9001
%%% Section 8.2 require an endpoint to reject.

-module(quic_transport_param_validation_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

%% max_idle_timeout = 10 as a two-byte varint, then one byte too many.
integer_with_trailing_bytes_test() ->
    ?assertMatch({error, _}, quic_tls:decode_transport_params(<<1, 3, 16#40, 10, 0>>)).

short_stateless_reset_token_test() ->
    ?assertMatch({error, _}, quic_tls:decode_transport_params(<<2, 8, 0:64>>)).

preferred_address_with_empty_cid_test() ->
    PA = <<0:32, 0:16, 0:128, 0:16, 0, 0:128>>,
    ?assertMatch(
        {error, _}, quic_tls:decode_transport_params(<<16#0d, (byte_size(PA)), PA/binary>>)
    ).

preferred_address_with_long_cid_test() ->
    PA = <<0:32, 0:16, 0:128, 0:16, 21, 0:168, 0:128>>,
    ?assertMatch(
        {error, _}, quic_tls:decode_transport_params(<<16#0d, (byte_size(PA)), PA/binary>>)
    ).

disable_active_migration_with_value_test() ->
    ?assertMatch({error, _}, quic_tls:decode_transport_params(<<16#0c, 1, 1>>)).

retry_scid_without_retry_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(server_tp(#{retry_scid => <<"retry-sc">>}))
    ).

missing_extension_test() ->
    ?assertMatch({pending_close, transport, 16#016d, _}, apply_tp(missing)).

undecodable_parameters_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp({error, invalid_transport_params})
    ).

valid_parameters_test() ->
    ?assertEqual(undefined, apply_tp(server_tp(#{}))).

%%====================================================================
%% Connection ID authentication (RFC 9000 Section 7.3)
%%====================================================================

missing_original_dcid_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(maps:remove(original_dcid, server_tp(#{})))
    ).

mismatched_original_dcid_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(server_tp(#{original_dcid => <<"other-dc">>}))
    ).

missing_initial_scid_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(maps:remove(initial_scid, server_tp(#{})))
    ).

mismatched_initial_scid_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(server_tp(#{initial_scid => <<"other-sc">>}))
    ).

retry_scid_matching_the_retry_test() ->
    ?assertEqual(undefined, apply_tp(server_tp(#{retry_scid => <<"retry-sc">>}), after_retry())).

missing_retry_scid_after_retry_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(server_tp(#{}), after_retry())
    ).

mismatched_retry_scid_after_retry_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _},
        apply_tp(server_tp(#{retry_scid => <<"other-rs">>}), after_retry())
    ).

%% A client that took a Retry from the server whose SCID was retry-sc.
after_retry() ->
    #state{hs = HS} = C = client(),
    C#state{hs = HS#hs{retry_received = true, retry_scid = <<"retry-sc">>}}.

%%====================================================================
%% version_information (RFC 9368 Sections 3 and 4)
%%====================================================================

version_information_decodes_test() ->
    ?assertEqual(
        {ok, #{version_information => {?QUIC_VERSION_1, [?QUIC_VERSION_1, ?QUIC_VERSION_2]}}},
        quic_tls:decode_transport_params(
            version_information(<<?QUIC_VERSION_1:32, ?QUIC_VERSION_1:32, ?QUIC_VERSION_2:32>>)
        )
    ).

version_information_malformed_test_() ->
    [
        ?_assertMatch({error, _}, quic_tls:decode_transport_params(version_information(V)))
     || V <- [
            <<>>,
            <<?QUIC_VERSION_1:24>>,
            <<?QUIC_VERSION_1:32, 1:16>>,
            <<0:32, ?QUIC_VERSION_1:32>>,
            <<?QUIC_VERSION_1:32, ?QUIC_VERSION_1:32, 0:32>>
        ]
    ].

%% An undecodable version_information closes like any other bad parameter.
version_information_malformed_closes_test() ->
    {error, Reason} = quic_tls:decode_transport_params(version_information(<<0:32>>)),
    ?assertMatch(
        {pending_close, transport, ?QUIC_TRANSPORT_PARAMETER_ERROR, _}, apply_tp({error, Reason})
    ).

client_accepts_chosen_version_in_use_test() ->
    ?assertEqual(
        undefined,
        apply_tp(server_tp(#{version_information => {?QUIC_VERSION_1, [?QUIC_VERSION_1]}}))
    ).

%% The server chose a version the client never offered.
client_refuses_chosen_version_not_offered_test() ->
    ?assertMatch(
        {pending_close, transport, ?QUIC_VERSION_NEGOTIATION_ERROR, _},
        apply_tp(server_tp(#{version_information => {?QUIC_VERSION_2, [?QUIC_VERSION_2]}}))
    ).

%% The server's Chosen Version must be the one its packets use.
client_refuses_chosen_version_not_in_use_test() ->
    C = quic_connection_test_support:state_set(
        client(), supported_versions, [?QUIC_VERSION_1, ?QUIC_VERSION_2]
    ),
    TP = server_tp(#{version_information => {?QUIC_VERSION_2, [?QUIC_VERSION_1, ?QUIC_VERSION_2]}}),
    ?assertMatch(
        {pending_close, transport, ?QUIC_VERSION_NEGOTIATION_ERROR, _}, apply_tp(TP, C)
    ),
    Switched = quic_connection_test_support:state_set(C, version, ?QUIC_VERSION_2),
    ?assertEqual(undefined, apply_tp(TP, Switched)).

version_information(Value) ->
    <<16#11, (byte_size(Value)), Value/binary>>.

apply_tp(TP) ->
    apply_tp(TP, client()).

apply_tp(TP, Client) ->
    S = quic_connection:apply_peer_transport_params(TP, Client),
    S#state.close_reason.

server_tp(Extra) ->
    maps:merge(#{original_dcid => <<"orig-dci">>, initial_scid => <<"server-c">>}, Extra).

client() ->
    #state{cfg = Cfg} = S = quic_connection_test_support:state_with_keys(client),
    S#state{dcid = <<"server-c">>, cfg = Cfg#conn_cfg{original_dcid = <<"orig-dci">>}}.

%%====================================================================
%% Unknown parameters (RFC 9000 Sections 7.4 and 7.4.2)
%%====================================================================

%% Values that decode as nothing in particular, a reserved id (27) among them.
unknown_parameters_are_ignored_test() ->
    Known = <<16#04, 1, 10>>,
    Unknown = <<
        <<(quic_varint:encode(Id))/binary, 3, 16#ff, 0, 1>>
     || Id <- [27 | lists:seq(16#1000, 16#1400)]
    >>,
    ?assertEqual(
        quic_tls:decode_transport_params(Known),
        quic_tls:decode_transport_params(<<Unknown/binary, Known/binary>>)
    ).

a_repeated_unknown_parameter_is_an_error_test() ->
    P = <<(quic_varint:encode(16#1000))/binary, 0>>,
    ?assertMatch({ok, _}, quic_tls:decode_transport_params(P)),
    ?assertMatch(
        {error, {transport_parameter_error, duplicate_parameter, _}},
        quic_tls:decode_transport_params(<<P/binary, 16#04, 1, 10, P/binary>>)
    ).
