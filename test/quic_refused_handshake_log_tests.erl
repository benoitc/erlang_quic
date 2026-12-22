%%% -*- erlang -*-
%%%
%%% A handshake that fails because of what the peer sent is not an error
%%% of this node: the connection stops without a crash report. A failure
%%% of our own still writes one.

-module(quic_refused_handshake_log_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("quic/include/quic.hrl").

%% logger handler callback
-export([log/2]).

unserved_alpn_is_not_an_error_test_() ->
    {timeout, 30, fun() ->
        with_server(fun(Port, Events) ->
            {ok, Conn} = quic:connect(
                <<"127.0.0.1">>, Port, #{alpn => [<<"not-served">>], verify => false}, self()
            ),
            receive
                {quic, Conn, {closed, Reason}} ->
                    ?assertMatch({peer_closed, transport, 16#178, _, _}, Reason)
            after 5000 -> error(no_close)
            end,
            ?assertEqual(stopped, wait_stopped(100)),
            Logged = Events(),
            ?assertEqual([], [E || #{level := L} = E <- Logged, L =/= debug]),
            ?assertMatch(
                [_ | _],
                [
                    R
                 || #{msg := {report, #{what := tls_alert_sent, role := server} = R}} <- Logged,
                    maps:get(reason, R) =:= no_application_protocol
                ]
            )
        end)
    end}.

internal_error_is_a_crash_test() ->
    ?assertExit(
        {tls_alert, internal_error},
        quic_connection:alert_and_exit(?TLS_ALERT_INTERNAL_ERROR, state(), internal_error)
    ),
    ?assertExit(
        {shutdown, {tls_alert, decrypt_error}},
        quic_connection:alert_and_exit(?TLS_ALERT_DECRYPT_ERROR, state(), decrypt_error)
    ).

state() ->
    quic_connection_test_support:server_with_peer_cid(<<"peer-cid">>).

with_server(Fun) ->
    {ok, _} = application:ensure_all_started(quic),
    {Cert, Key} = quic_test_echo_server:cert_and_key(),
    {ok, _} = quic:start_server(?MODULE, 0, #{cert => Cert, key => Key, alpn => [<<"echo">>]}),
    {ok, Port} = quic:get_server_port(?MODULE),
    #{level := Level} = logger:get_primary_config(),
    Tab = ets:new(events, [public, ordered_set]),
    ok = logger:add_handler(?MODULE, ?MODULE, #{level => all, config => #{tab => Tab}}),
    ok = logger:set_primary_config(level, debug),
    try
        Fun(Port, fun() -> [E || {_, E} <- ets:tab2list(Tab)] end)
    after
        logger:set_primary_config(level, Level),
        logger:remove_handler(?MODULE),
        quic:stop_server(?MODULE)
    end.

log(Event, #{config := #{tab := Tab}}) ->
    ets:insert(Tab, {erlang:unique_integer([monotonic]), Event}).

wait_stopped(0) ->
    still_running;
wait_stopped(Tries) ->
    case quic:get_server_connections(?MODULE) of
        {ok, []} ->
            stopped;
        _ ->
            timer:sleep(20),
            wait_stopped(Tries - 1)
    end.
