%%% -*- erlang -*-
%%%
%%% verify and require_client_cert given to quic_h3:start_server/3 next to
%%% cert and key reach the listener, as they do in quic_opts.

-module(quic_h3_server_client_auth_tests).

-include_lib("eunit/include/eunit.hrl").

%% TLS alert certificate_required (RFC 9846 Section 6.2).
-define(CERTIFICATE_REQUIRED, 16#0174).

client_auth_test_() ->
    {setup,
        fun() ->
            {ok, _} = application:ensure_all_started(quic),
            #{server_config := ServerCfg, client_config := ClientCfg} = chain(),
            #{
                server => creds(ServerCfg),
                client => creds(ClientCfg),
                cacerts => proplists:get_value(cacerts, ServerCfg)
            }
        end,
        fun(_) -> ok end, fun(#{server := Server, client := Client, cacerts := CAs}) ->
            Require = #{cacerts => CAs, require_client_cert => true},
            [
                {"a client without a certificate is refused",
                    ?_assertMatch(
                        {error, {peer_closed, transport, ?CERTIFICATE_REQUIRED, _, _}},
                        connect(maps:merge(Server, Require), #{})
                    )},
                {"one with a certificate is not",
                    ?_assertEqual(ok, connect(maps:merge(Server, Require), Client))},
                {"verify asks for one and takes none",
                    ?_assertEqual(
                        ok, connect(Server#{cacerts => CAs, verify => verify_peer}, #{})
                    )},
                {"verify checks one that is sent",
                    ?_assertMatch(
                        {error, _},
                        connect(
                            Server#{cacerts => [own_ca()], verify => verify_peer}, Client
                        )
                    )},
                {"quic_opts wins",
                    ?_assertEqual(
                        ok,
                        connect(
                            maps:merge(
                                Server, Require#{quic_opts => #{require_client_cert => false}}
                            ),
                            #{}
                        )
                    )},
                {"no CA to check against fails the start", [
                    ?_assertMatch(
                        {error, client_auth_needs_cacerts}, start(maps:merge(Server, Opt))
                    )
                 || Opt <- [#{verify => verify_peer}, #{require_client_cert => true}]
                ]},
                {"fail_if_no_peer_cert is refused, not ignored",
                    ?_assertMatch(
                        {error, {bad_option, {fail_if_no_peer_cert, _}}},
                        start(Server#{cacerts => CAs, fail_if_no_peer_cert => true})
                    )}
            ]
        end}.

%%====================================================================
%% Helpers
%%====================================================================

start(Opts) ->
    quic_h3:start_server(?MODULE, 0, Opts).

connect(ServerOpts, ClientOpts) ->
    {ok, _} = start(ServerOpts),
    try
        {ok, Port} = quic:get_server_port(?MODULE),
        Trap = process_flag(trap_exit, true),
        Result = quic_h3:connect(
            <<"127.0.0.1">>, Port, ClientOpts#{verify => verify_none, sync => true}
        ),
        %% The client can be connected before the server has seen that no
        %% certificate came.
        Answer =
            case Result of
                {ok, Conn} -> answer(Conn);
                {error, _} -> Result
            end,
        process_flag(trap_exit, Trap),
        Answer
    after
        quic_h3:stop_server(?MODULE)
    end.

answer(Conn) ->
    Request = [
        {<<":method">>, <<"GET">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"localhost">>},
        {<<":path">>, <<"/">>}
    ],
    _ = catch quic_h3:request(Conn, Request),
    Result =
        receive
            {quic_h3, Conn, {response, _, _, _}} -> ok;
            {quic_h3, Conn, {closed, Reason}} -> {error, Reason};
            {'EXIT', Conn, Reason} -> {error, Reason}
        after 5000 -> no_answer
        end,
    _ = catch quic_h3:close(Conn),
    Result.

chain() ->
    Key = [{key, {rsa, 2048, 65537}}],
    Side = #{root => Key, intermediates => [], peer => Key},
    public_key:pkix_test_data(#{server_chain => Side, client_chain => Side}).

own_ca() ->
    #{client_config := Config} = chain(),
    hd(proplists:get_value(cacerts, Config)).

creds(Config) ->
    {Type, Der} = proplists:get_value(key, Config),
    #{cert => proplists:get_value(cert, Config), key => public_key:der_decode(Type, Der)}.
