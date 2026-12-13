%%% -*- erlang -*-
%%%
%%% A callback that crashes is logged with its stack trace, whose frames
%%% hold the arguments of each call: secrets an sni_callback or a
%%% psk_callback was handling. The frames keep only the arity, and a
%%% callback's rejected result is redacted.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
-module(quic_log_redaction_tests).

-export([log/2, leak/1]).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-define(SECRET, "S3CRET-7f1c9a").

sni_callback_crash_logs_no_argument_test() ->
    State = with_sni_callback(fun(_Name) -> leak(?SECRET) end),
    {{error, _}, Events} = captured(fun() ->
        quic_connection:resolve_server_cert(#{server_name => <<"example.com">>}, State)
    end),
    check_event(sni_callback_failed, Events).

alpn_handler_crash_logs_no_argument_test() ->
    State = quic_connection_test_support:with_alpn_handler(
        quic_connection_test_support:state_for_role(server),
        fun(_Conn, _Alpn) -> leak(?SECRET) end
    ),
    {{error, _}, Events} = captured(fun() ->
        quic_connection:run_alpn_handler(<<"h3">>, State)
    end),
    check_event(alpn_handler_failed, Events).

psk_callback_crash_logs_no_argument_test() ->
    Hello = #{pre_shared_key => #{identities => [{<<"id">>, 0}]}},
    Config = #{psk_callback => fun(_Identity) -> leak(?SECRET) end},
    {none, Events} = captured(fun() ->
        quic_tls_negotiation:known_external_psk(Hello, Config)
    end),
    check_event(psk_callback_failed, Events).

sni_callback_rejected_result_logs_no_key_test() ->
    Key = public_key:generate_key({namedCurve, secp256r1}),
    State = with_sni_callback(fun(_Name) -> {ok, #{cert => bad, key => Key}} end),
    {{error, _}, Events} = captured(fun() ->
        quic_connection:resolve_server_cert(#{server_name => <<"example.com">>}, State)
    end),
    [{_Level, Report, Text}] = events(sni_callback_rejected, Events),
    ?assertNot(has_key(Report, Key)),
    ?assertEqual(nomatch, string:find(Text, "ECPrivateKey")).

leak(S) ->
    erlang:error(boom, [S]).

%%====================================================================
%% Helpers
%%====================================================================

with_sni_callback(Fn) ->
    #state{cfg = Cfg} = S = quic_connection_test_support:state_for_role(server),
    S#state{cfg = Cfg#conn_cfg{sni_callback = Fn}}.

%% The event is there, names leak/1 among its frames, and its text holds
%% no trace of the secret.
check_event(What, Events) ->
    [{_Level, Report, Text}] = events(What, Events),
    Stack = maps:get(stacktrace, Report, maps:get(stack, Report, [])),
    ?assertEqual(nomatch, string:find(Text, "S3CRET")),
    ?assertMatch([_ | _], [F || {?MODULE, leak, 1, _} = F <- Stack]).

has_key(Term, Key) when Term =:= Key -> true;
has_key(T, Key) when is_tuple(T) -> has_key(tuple_to_list(T), Key);
has_key(M, Key) when is_map(M) -> has_key(maps:to_list(M), Key);
has_key([H | T], Key) -> has_key(H, Key) orelse has_key(T, Key);
has_key(_, _) -> false.

events(What, Events) ->
    [{Level, Report, Text} || {logged, Level, W, Report, Text} <- Events, W =:= What].

log(#{level := Level, msg := Msg} = Event, #{config := #{pid := Pid}}) ->
    What =
        case Msg of
            {report, #{what := W}} -> W;
            _ -> other
        end,
    Report =
        case Msg of
            {report, R} -> R;
            _ -> #{}
        end,
    Text = lists:flatten(
        io_lib:format("~ts", [logger_formatter:format(Event, #{single_line => true})])
    ),
    Pid ! {logged, Level, What, Report, Text},
    ok.

%% Runs Fun with every log event, of any level and domain, sent here.
captured(Fun) ->
    flush_logged(),
    Id = list_to_atom("quic_log_redaction_" ++ integer_to_list(erlang:unique_integer([positive]))),
    #{level := Primary} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, all),
    ok = logger:add_handler(Id, ?MODULE, #{level => all, config => #{pid => self()}}),
    try
        Result = Fun(),
        {Result, logged()}
    after
        logger:remove_handler(Id),
        logger:set_primary_config(level, Primary)
    end.

logged() ->
    receive
        {logged, _, _, _, _} = E -> [E | logged()]
    after 0 -> []
    end.

flush_logged() ->
    _ = logged(),
    ok.
