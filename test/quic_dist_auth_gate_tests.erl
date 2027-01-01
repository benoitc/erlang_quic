%%% -*- erlang -*-
%%%
%%% Tests for the distribution auth gate and the connection handoff.
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0
%%%

-module(quic_dist_auth_gate_tests).

-export([log/2]).

-include_lib("eunit/include/eunit.hrl").
-include_lib("public_key/include/public_key.hrl").
-include("quic_dist.hrl").

%%====================================================================
%% Fake connection
%%====================================================================

%% Answers the handful of gen_statem calls a controller makes during
%% startup, and reports every ownership change to Watcher so a test can
%% tell when it happened relative to start_link/2 returning.
fake_conn(Watcher) ->
    fake_conn(Watcher, 0).

fake_conn(Watcher, SetOwnerDelay) ->
    spawn(fun() -> fake_conn_loop(Watcher, SetOwnerDelay, 0) end).

fake_conn_loop(Watcher, Delay, NextStream) ->
    receive
        {'$gen_call', From, {set_owner, Owner}} ->
            %% Announce before replying, and hold the reply, so a caller
            %% can tell whether it was blocked on this call.
            Watcher ! {owner_set, Owner},
            timer:sleep(Delay),
            gen_statem:reply(From, ok),
            fake_conn_loop(Watcher, Delay, NextStream);
        {'$gen_call', From, open_stream} ->
            gen_statem:reply(From, {ok, NextStream}),
            fake_conn_loop(Watcher, Delay, NextStream + 4);
        {'$gen_cast', Cast} ->
            Watcher ! {conn_cast, Cast},
            fake_conn_loop(Watcher, Delay, NextStream);
        {'$gen_call', From, Other} ->
            Watcher ! {conn_call, Other},
            gen_statem:reply(From, ok),
            fake_conn_loop(Watcher, Delay, NextStream);
        stop ->
            ok;
        _ ->
            fake_conn_loop(Watcher, Delay, NextStream)
    end.

start_server_controller(Conn, Auth) ->
    quic_dist_controller:start_link(Conn, server, Auth).

%%====================================================================
%% Server auth gate
%%====================================================================

%% Without a `connected' event the controller must not admit the peer,
%% and it must not run the callback either.
auth_gate_waits_for_connected_test() ->
    Conn = fake_conn(self()),
    Marker = self(),
    Cb = fun(_C, _Side, _T) ->
        Marker ! callback_ran,
        {ok, ok}
    end,
    {ok, Ctrl} = start_server_controller(Conn, {Cb, 5000}),
    timer:sleep(200),
    ?assertEqual(init_state, current_state(Ctrl)),
    ?assertNot(got(callback_ran)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

auth_gate_admits_on_ok_test() ->
    Conn = fake_conn(self()),
    Cb = fun(_C, Side, _T) -> {ok, Side} end,
    {ok, Ctrl} = start_server_controller(Conn, {Cb, 5000}),
    Ctrl ! {quic, Conn, {connected, #{}}},
    ?assertEqual(handshaking, wait_for_state(Ctrl, handshaking, 40)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% A refusal is an outcome, not a crash: the controller stops `normal' so
%% it produces no crash report and cannot take a trapping listener with it.
auth_gate_refuses_on_error_test() ->
    Conn = fake_conn(self()),
    Cb = fun(_C, _Side, _T) -> {error, denied} end,
    {ok, Ctrl} = start_server_controller(Conn, {Cb, 5000}),
    MRef = erlang:monitor(process, Ctrl),
    Ctrl ! {quic, Conn, {connected, #{}}},
    receive
        {'DOWN', MRef, process, Ctrl, Reason} ->
            ?assertEqual(normal, Reason)
    after 2000 ->
        ?assert(false)
    end,
    Conn ! stop.

%% The deadline guards the wait for the QUIC handshake. It is what the
%% gatekeeper's `after Timeout' used to be.
auth_gate_times_out_without_connected_test() ->
    Conn = fake_conn(self()),
    Cb = fun(_C, _Side, _T) -> {ok, ok} end,
    {ok, Ctrl} = start_server_controller(Conn, {Cb, 150}),
    MRef = erlang:monitor(process, Ctrl),
    receive
        {'DOWN', MRef, process, Ctrl, Reason} ->
            ?assertEqual(normal, Reason)
    after 2000 ->
        ?assert(false)
    end,
    Conn ! stop.

%% No callback configured: no gate at all.
no_auth_proceeds_without_connected_test() ->
    Conn = fake_conn(self()),
    {ok, Ctrl} = start_server_controller(Conn, undefined),
    ?assertEqual(handshaking, wait_for_state(Ctrl, handshaking, 40)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%%====================================================================
%% Authenticated node
%%====================================================================

admit_authenticated(Conn, AuthNode) ->
    Cb = fun(_C, _Side, _T) -> {ok, {authenticated_node, AuthNode}} end,
    {ok, Ctrl} = start_server_controller(Conn, {Cb, 5000}),
    Ctrl ! {quic, Conn, {connected, #{}}},
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    Ctrl.

claim_matching_name_is_admitted_test() ->
    Conn = fake_conn(self()),
    Ctrl = admit_authenticated(Conn, 'a@host'),
    ?assertEqual(ok, quic_dist_controller:claim_node(Ctrl, {static, "a@host"})),
    ?assertEqual({ok, 'a@host'}, quic_dist_controller:get_node(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% Every claim other than the authenticated name stops the controller
%% normally and answers with the mismatch, so dist_util shuts down.
claim_other_name_is_refused_test_() ->
    Claims = [{static, "b@host"}, {static, "a@host2"}, {dynamic, "host"}, malformed],
    [{lists:flatten(io_lib:format("~p", [C])), fun() -> refused_claim(C) end} || C <- Claims].

refused_claim(Claim) ->
    Conn = fake_conn(self()),
    Ctrl = admit_authenticated(Conn, 'a@host'),
    MRef = erlang:monitor(process, Ctrl),
    ?assertEqual(
        {error, {auth_identity_mismatch, 'a@host', claimed(Claim)}},
        quic_dist_controller:claim_node(Ctrl, Claim)
    ),
    receive
        {'DOWN', MRef, process, Ctrl, Reason} -> ?assertEqual(normal, Reason)
    after 2000 ->
        ?assert(false)
    end,
    Conn ! stop.

claimed({static, Name}) -> Name;
claimed(Claim) -> Claim.

%% A callback that does not name a node admits any claim; the peer is
%% named once dist_util completes the handshake.
claim_without_authenticated_node_is_admitted_test() ->
    Conn = fake_conn(self()),
    Cb = fun(_C, _Side, _T) -> {ok, anything} end,
    {ok, Ctrl} = start_server_controller(Conn, {Cb, 5000}),
    Ctrl ! {quic, Conn, {connected, #{}}},
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    ?assertEqual(ok, quic_dist_controller:claim_node(Ctrl, {static, "b@host"})),
    ?assertEqual(undefined, quic_dist_controller:get_node(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% An unauthenticated claim makes no atom: the name comes from the peer
%% before any cookie check.
claim_creates_no_atom_test_() ->
    U =
        "zq" ++ integer_to_list(erlang:system_time()) ++
            integer_to_list(erlang:unique_integer([positive])),
    Claims = [{static, U ++ "@host"}, {dynamic, U}, {static, U ++ "x@"}],
    [
        {lists:flatten(io_lib:format("~p", [C])), fun() -> claim_creates_no_atom(C) end}
     || C <- Claims
    ].

claim_creates_no_atom({_, Name} = Claim) ->
    Conn = fake_conn(self()),
    {ok, Ctrl} = start_server_controller(Conn, undefined),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    ?assertEqual(ok, quic_dist_controller:claim_node(Ctrl, Claim)),
    ?assertError(badarg, list_to_existing_atom(Name)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% net_kernel makes an atom of the host with a name in front, and a node
%% does not survive one that does not fit.
dynamic_host_fits_an_atom_test() ->
    Host = fun(N) -> {dynamic, lists:duplicate(N, $h)} end,
    ?assertEqual(ok, claim(Host(241))),
    ?assertEqual({error, host_too_long}, claim(Host(242))),
    ?assertEqual({error, host_too_long}, claim(Host(60000))),
    %% The longest name net_kernel makes for the longest host.
    Longest = integer_to_list(1 bsl 64, 36) ++ "@" ++ element(2, Host(241)),
    ?assertEqual(255, length(Longest)),
    ?assert(is_atom(list_to_atom(Longest))).

%% dist_util makes an atom of the name before it checks the cookie, so a
%% peer nothing has authenticated can announce only so many new ones.
unknown_names_are_limited_test_() ->
    {setup, fun count_so_far/0, fun(N) -> atomics:put(names(), 1, N) end, [
        {"new names stop at the limit", fun new_names_stop_at_the_limit/0},
        {"the limit is logged once", fun the_limit_is_logged_once/0},
        {"the cookie takes a name off the count", fun the_cookie_takes_a_name_off/0}
    ]}.

%% The count is made on first use.
count_so_far() ->
    new = quic_dist_auth:admit_name({dynamic, "host"}),
    ok = quic_dist_auth:name_verified(),
    atomics:get(names(), 1).

new_names_stop_at_the_limit() ->
    ok = atomics:put(names(), 1, 99999),
    ?assertEqual(ok, claim(new_name())),
    ?assertEqual(100000, atomics:get(names(), 1)),
    ?assertEqual({error, too_many_unknown_names}, claim(new_name())),
    ?assertEqual({error, too_many_unknown_names}, claim({dynamic, "host"})),
    ?assertEqual(100000, atomics:get(names(), 1)),
    %% A node seen before still connects.
    ?assertEqual(ok, claim({static, atom_to_list(node())})),
    ?assertEqual(100000, atomics:get(names(), 1)).

%% A peer decides how often it is refused, so it is logged once.
the_limit_is_logged_once() ->
    ok = atomics:put(names(), 1, 100000),
    ok = atomics:put(names(), 2, 0),
    ok = logger:add_handler(?MODULE, ?MODULE, #{config => self(), level => warning}),
    try
        [refused = quic_dist_auth:admit_name(new_name()) || _ <- lists:seq(1, 50)],
        ?assertEqual(1, logged(dist_unknown_names_refused))
    after
        ok = logger:remove_handler(?MODULE)
    end.

%% The logger handler.
log(#{msg := {report, #{what := What}}}, #{config := Pid}) ->
    Pid ! {logged, What};
log(_Event, _Config) ->
    ok.

logged(What) ->
    receive
        {logged, What} -> 1 + logged(What)
    after 0 -> 0
    end.

the_cookie_takes_a_name_off() ->
    ok = atomics:put(names(), 1, 10),
    {Conn, Ctrl} = unauthenticated_controller(),
    ok = quic_dist_controller:claim_node(Ctrl, new_name()),
    ?assertEqual(11, atomics:get(names(), 1)),
    Ctrl ! {handshake_complete, node()},
    connected = wait_for_state(Ctrl, connected, 40),
    ?assertEqual(10, atomics:get(names(), 1)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% What the peer is answered, on a connection of its own.
claim(Claim) ->
    {Conn, Ctrl} = unauthenticated_controller(),
    Reply = quic_dist_controller:claim_node(Ctrl, Claim),
    Conn ! stop,
    Reply.

unauthenticated_controller() ->
    Conn = fake_conn(self()),
    {ok, Ctrl} = start_server_controller(Conn, undefined),
    true = unlink(Ctrl),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    {Conn, Ctrl}.

new_name() ->
    {static, "new" ++ integer_to_list(erlang:unique_integer([positive])) ++ "@unknown.host"}.

names() ->
    persistent_term:get({quic_dist_auth, unknown_names}).

%%====================================================================
%% Certificate against the host of the announced name (verify_peer)
%%====================================================================

%% A connection that answers `peercert' with Reply.
cert_conn(Reply) ->
    spawn(fun() -> cert_conn_loop(Reply) end).

cert_conn_loop(Reply) ->
    receive
        {'$gen_call', From, peercert} ->
            gen_statem:reply(From, Reply),
            cert_conn_loop(Reply);
        {'$gen_call', From, _Other} ->
            gen_statem:reply(From, ok),
            cert_conn_loop(Reply);
        stop ->
            ok;
        _ ->
            cert_conn_loop(Reply)
    end.

cert_with_san(Names) ->
    Key = {key, {namedCurve, secp256r1}},
    San = #'Extension'{extnID = ?'id-ce-subjectAltName', extnValue = Names, critical = false},
    Extensions = [San || Names =/= []],
    Conf = public_key:pkix_test_data(#{
        root => [Key], peer => [Key, {extensions, Extensions}]
    }),
    proplists:get_value(cert, Conf).

verifying_controller(Conn, Auth) ->
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, server, Auth, true),
    Auth =:= undefined orelse (Ctrl ! {quic, Conn, {connected, #{}}}),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    Ctrl.

claim_with_cert(PeerCert, Auth, Claim) ->
    Conn = cert_conn(PeerCert),
    Ctrl = verifying_controller(Conn, Auth),
    MRef = erlang:monitor(process, Ctrl),
    Reply = quic_dist_controller:claim_node(Ctrl, Claim),
    Stopped =
        case Reply of
            ok ->
                _ = quic_dist_controller:get_node(Ctrl),
                gen_statem:stop(Ctrl),
                running;
            {error, _} ->
                receive
                    {'DOWN', MRef, process, Ctrl, Reason} -> {stopped, Reason}
                after 2000 -> running
                end
        end,
    Conn ! stop,
    {Reply, Stopped}.

claim_host_is_checked_against_cert_test_() ->
    Ip = {ok, cert_with_san([{iPAddress, <<127, 0, 0, 1>>}])},
    Dns = {ok, cert_with_san([{dNSName, "*.example.com"}])},
    NoSan = {ok, cert_with_san([])},
    Admitted = {ok, running},
    Refused = fun(Claimed) -> {{error, {cert_host_mismatch, Claimed}}, {stopped, normal}} end,
    Static = fun(Name) -> {static, Name} end,
    [
        {Title, ?_assertEqual(Expected, claim_with_cert(PeerCert, undefined, Claim))}
     || {Title, Expected, PeerCert, Claim} <- [
            {"IP address in the certificate", Admitted, Ip, Static("a@127.0.0.1")},
            {"another IP address", Refused("a@127.0.0.2"), Ip, Static("a@127.0.0.2")},
            {"host name in the certificate", Admitted, Dns, Static("a@N1.example.com")},
            {"another host name", Refused("a@elsewhere.test"), Dns, Static("a@elsewhere.test")},
            {"host name against an IP certificate", Refused("a@localhost"), Ip,
                Static("a@localhost")},
            {"certificate without subjectAltName", Refused("a@127.0.0.1"), NoSan,
                Static("a@127.0.0.1")},
            {"no certificate", Refused("a@127.0.0.1"), {error, no_peercert}, Static("a@127.0.0.1")},
            {"connection not up", Refused("a@127.0.0.1"), {error, {invalid_state, handshaking}},
                Static("a@127.0.0.1")},
            {"two hosts", Refused("a@127.0.0.1@x"), Ip, Static("a@127.0.0.1@x")},
            {"no host", Refused("127.0.0.1"), Ip, Static("127.0.0.1")},
            {"no name", Refused("@127.0.0.1"), Ip, Static("@127.0.0.1")},
            {"malformed", Refused(malformed), Ip, malformed},
            {"dynamic name on a host in the certificate", Admitted, Ip, {dynamic, "127.0.0.1"}},
            {"dynamic name on another host", Refused({dynamic, "elsewhere.test"}), Ip,
                {dynamic, "elsewhere.test"}},
            {"dynamic name without a certificate", Refused({dynamic, "127.0.0.1"}),
                {error, no_peercert}, {dynamic, "127.0.0.1"}},
            {"dynamic name with a node part", Refused({dynamic, "a@127.0.0.1"}), Ip,
                {dynamic, "a@127.0.0.1"}},
            {"dynamic name without a host", Refused({dynamic, ""}), Ip, {dynamic, ""}}
        ]
    ].

%% A node the callback named is held to that name, not to the
%% certificate; a callback that names none leaves the certificate check.
claim_with_cert_and_callback_test_() ->
    Dns = {ok, cert_with_san([{dNSName, "elsewhere.test"}])},
    Named = {fun(_C, _Side, _T) -> {ok, {authenticated_node, 'a@127.0.0.1'}} end, 5000},
    Unnamed = {fun(_C, _Side, _T) -> {ok, anything} end, 5000},
    [
        ?_assertEqual({ok, running}, claim_with_cert(Dns, Named, {static, "a@127.0.0.1"})),
        ?_assertEqual(
            {
                {error, {auth_identity_mismatch, 'a@127.0.0.1', "a@elsewhere.test"}},
                {stopped, normal}
            },
            claim_with_cert(Dns, Named, {static, "a@elsewhere.test"})
        ),
        ?_assertEqual(
            {{error, {cert_host_mismatch, "a@127.0.0.1"}}, {stopped, normal}},
            claim_with_cert(Dns, Unnamed, {static, "a@127.0.0.1"})
        ),
        ?_assertEqual({ok, running}, claim_with_cert(Dns, Unnamed, {static, "a@elsewhere.test"}))
    ].

%% Without verify_peer no certificate is asked for and none is looked at.
claim_without_verify_ignores_cert_test() ->
    Conn = cert_conn({error, no_peercert}),
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, server, undefined),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    ?assertEqual(ok, quic_dist_controller:claim_node(Ctrl, {static, "a@127.0.0.1"})),
    gen_statem:stop(Ctrl),
    Conn ! stop.

authenticated_node_must_be_an_atom_test() ->
    Bad = {ok, {authenticated_node, "a@host"}},
    ?assertEqual(
        {error, {auth_callback_bad_return, Bad}},
        quic_dist_auth:run(fun(_, _, _) -> Bad end, self(), server, 1000)
    ),
    Good = {ok, {authenticated_node, 'a@host'}},
    ?assertEqual(Good, quic_dist_auth:run(fun(_, _, _) -> Good end, self(), server, 1000)).

%% The name is read as dist_util reads it (kernel dist_util:recv_name/1).
peer_name_test_() ->
    NameMe = 16#02 bsl 32,
    New = fun(Flags, Name) ->
        Bin = list_to_binary(Name),
        binary_to_list(<<$N, Flags:64, 7:32, (byte_size(Bin)):16, Bin/binary>>)
    end,
    [
        ?_assertEqual({static, "a@host"}, quic_dist_auth:peer_name(New(0, "a@host"))),
        ?_assertEqual({dynamic, "host"}, quic_dist_auth:peer_name(New(NameMe, "host"))),
        ?_assertEqual(
            {static, "a@host"},
            quic_dist_auth:peer_name(binary_to_list(<<$n, 6:16, 0:32, "a@host">>))
        ),
        %% Bytes after the announced length are not part of the name.
        ?_assertEqual(
            {static, "a@h"},
            quic_dist_auth:peer_name(
                binary_to_list(<<$N, 0:64, 7:32, 3:16, "a@hostXYZ">>)
            )
        ),
        ?_assertEqual(
            malformed,
            quic_dist_auth:peer_name(binary_to_list(<<$N, 0:64, 7:32, 40:16, "a@h">>))
        ),
        ?_assertEqual(malformed, quic_dist_auth:peer_name("Nshort")),
        ?_assertEqual(malformed, quic_dist_auth:peer_name("n")),
        ?_assertEqual(not_name, quic_dist_auth:peer_name([$r, 0, 0, 0, 1])),
        ?_assertEqual(not_name, quic_dist_auth:peer_name(<<"Nbinary">>))
    ].

%%====================================================================
%% Handshake buffer bound
%%====================================================================

%% Bytes that are not a tick frame.
filler(N) -> binary:copy(<<1>>, N).

handshaking_controller() ->
    Conn = fake_conn(self()),
    {ok, Ctrl} = start_server_controller(Conn, undefined),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    {Conn, Ctrl}.

control_stream_over_bound_stops_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    MRef = erlang:monitor(process, Ctrl),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, filler(70000), false}},
    ?assertEqual(normal, down_reason(MRef)),
    Conn ! stop.

control_stream_under_bound_is_read_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Data = filler(1000),
    Framed = <<(byte_size(Data)):16/big-unsigned, Data/binary>>,
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, Framed, false}},
    ?assertEqual({ok, binary_to_list(Data)}, quic_dist_controller:recv(Ctrl, 0, 1000)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% Back-to-back handshake messages (such as dist_util's send_status("sok")
%% followed immediately by send_challenge) arriving in a single STREAM frame
%% must be delivered one message per recv(Ctrl, 0, ...) call.
control_stream_coalesced_handshake_messages_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Status = <<"sok">>,
    Challenge = <<$N, 0:64, 42:32, 1:32, 6:16, "a@host">>,
    Coalesced = <<
        (byte_size(Status)):16/big-unsigned,
        Status/binary,
        (byte_size(Challenge)):16/big-unsigned,
        Challenge/binary
    >>,
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, Coalesced, false}},
    ?assertEqual({ok, binary_to_list(Status)}, quic_dist_controller:recv(Ctrl, 0, 1000)),
    ?assertEqual({ok, binary_to_list(Challenge)}, quic_dist_controller:recv(Ctrl, 0, 1000)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% A handshake message split across two STREAM frames waits until all of it
%% has arrived, and a chunk starting with four zero bytes inside a payload
%% is not stripped as a tick frame.
control_stream_split_handshake_message_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    Msg = <<$N, 0:64, 7:32, 1:32, 6:16, "a@host">>,
    Framed = <<(byte_size(Msg)):16/big-unsigned, Msg/binary>>,
    <<Part1:3/binary, Part2/binary>> = Framed,
    Parent = self(),
    Reader = spawn(fun() ->
        Parent ! {recv_res, quic_dist_controller:recv(Ctrl, 0, 1000)}
    end),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, Part1, false}},
    receive
        {recv_res, Early} -> ?assertEqual(unexpected_early_read, Early)
    after 50 ->
        ok
    end,
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, Part2, false}},
    receive
        {recv_res, Res} -> ?assertEqual({ok, binary_to_list(Msg)}, Res)
    after 1000 ->
        ?assert(false)
    end,
    _ = Reader,
    gen_statem:stop(Ctrl),
    Conn ! stop.

control_stream_send_frames_with_2_byte_length_test() ->
    Conn = fake_conn(self()),
    {ok, Ctrl} = start_server_controller(Conn, undefined),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    ?assertEqual(ok, quic_dist_controller:send(Ctrl, "sok")),
    receive
        {conn_call, {send_data, ?QUIC_DIST_CONTROL_STREAM, Wire, false}} ->
            ?assertEqual(<<3:16/big-unsigned, "sok">>, Wire)
    after 1000 ->
        ?assert(false)
    end,
    ?assertEqual(
        {error, message_too_large},
        quic_dist_controller:send(Ctrl, binary:copy(<<$a>>, 70000))
    ),
    gen_statem:stop(Ctrl),
    Conn ! stop.

data_stream_over_bound_before_naming_stops_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    MRef = erlang:monitor(process, Ctrl),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_DATA_STREAM_BASE, filler(70000), false}},
    ?assertEqual(normal, down_reason(MRef)),
    Conn ! stop.

data_stream_buffered_once_named_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    {ok, _} = quic_dist_controller:get_address(Ctrl, 'b@host'),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_DATA_STREAM_BASE, filler(70000), false}},
    ?assertEqual(handshaking, current_state(Ctrl)),
    ?assert(is_process_alive(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% A peer has 16 data streams. Before its cookie is checked a 17th
%% stream closes the connection, whatever it carries: each stream costs
%% an entry, and one that ends hands its stream credit back.
early_streams_over_bound_stop_test_() ->
    [?_test(early_streams_over_bound_stop(Data)) || Data <- [<<1>>, <<>>]].

early_streams_over_bound_stop(Data) ->
    {Conn, Ctrl} = handshaking_controller(),
    MRef = erlang:monitor(process, Ctrl),
    early_streams(Ctrl, Conn, ?QUIC_DIST_DATA_STREAMS, Data),
    ?assertEqual(handshaking, current_state(Ctrl)),
    Ctrl ! {quic, Conn, {stream_data, 2 + 4 * ?QUIC_DIST_DATA_STREAMS, Data, true}},
    ?assertEqual(normal, down_reason(MRef)),
    Conn ! stop.

%% More data on a stream already seen is not another stream.
early_streams_at_bound_take_more_data_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    early_streams(Ctrl, Conn, ?QUIC_DIST_DATA_STREAMS, <<1>>),
    early_streams(Ctrl, Conn, ?QUIC_DIST_DATA_STREAMS, <<1>>),
    ?assertEqual(handshaking, current_state(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

early_streams_are_not_counted_after_cookie_check_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    {ok, _} = quic_dist_controller:get_address(Ctrl, 'b@host'),
    early_streams(Ctrl, Conn, 4 * ?QUIC_DIST_DATA_STREAMS, <<1>>),
    ?assertEqual(handshaking, current_state(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% A dialing controller does not count them: its connection grants the
%% peer no further streams until the handshake completes.
dialing_early_streams_are_not_counted_test() ->
    {Conn, Ctrl} = dialing_controller(),
    early_streams(Ctrl, Conn, 4 * ?QUIC_DIST_DATA_STREAMS, <<1>>),
    ?assertEqual(handshaking, current_state(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% N unidirectional streams of the peer, each with Data and FIN.
early_streams(Ctrl, Conn, N, Data) ->
    [Ctrl ! {quic, Conn, {stream_data, 2 + 4 * I, Data, true}} || I <- lists:seq(0, N - 1)],
    ok.

%% An `auth_callback' names the peer at its name message, before its
%% cookie is checked: the bound holds until dist_util asks for the address.
data_stream_over_bound_after_claim_stops_test() ->
    {Conn, Ctrl} = claimed_controller(),
    MRef = erlang:monitor(process, Ctrl),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_DATA_STREAM_BASE, filler(70000), false}},
    ?assertEqual(normal, down_reason(MRef)),
    Conn ! stop.

data_stream_buffered_after_claim_and_cookie_check_test() ->
    {Conn, Ctrl} = claimed_controller(),
    {ok, _} = quic_dist_controller:get_address(Ctrl, 'b@host'),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_DATA_STREAM_BASE, filler(70000), false}},
    ?assertEqual(handshaking, current_state(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

claimed_controller() ->
    Conn = fake_conn(self()),
    Ctrl = admit_authenticated(Conn, 'b@host'),
    ok = quic_dist_controller:claim_node(Ctrl, {static, "b@host"}),
    {Conn, Ctrl}.

%% A dialing controller never closes on early data: a legitimate peer may
%% send as soon as it is up. The connection window bounds it instead, held
%% at handshake size until the handshake completes.
dialing_controller() ->
    Conn = fake_conn(self()),
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, client),
    quic_dist_controller:set_node(Ctrl, 'b@host'),
    handshaking = wait_for_state(Ctrl, handshaking, 40),
    {Conn, Ctrl}.

%% Data past the bound, a stream that ends and one that is reset: none
%% costs a call into the connection or closes it.
dialing_early_data_is_buffered_without_calls_test() ->
    {Conn, Ctrl} = dialing_controller(),
    Sid = ?QUIC_DIST_DATA_STREAM_BASE + 1,
    _ = conn_events(Conn),
    Ctrl ! {quic, Conn, {stream_data, Sid, filler(70000), false}},
    Ctrl ! {quic, Conn, {stream_data, Sid + 4, filler(70000), true}},
    Ctrl ! {quic, Conn, {stream_reset, Sid, 0}},
    ?assertEqual(handshaking, current_state(Ctrl)),
    ?assertEqual([], conn_events(Conn)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% The window is given back when the handshake completes.
dialing_credit_is_released_on_handshake_complete_test() ->
    {Conn, Ctrl} = dialing_controller(),
    _ = conn_events(Conn),
    Ctrl ! {handshake_complete, 'b@host'},
    ?assertEqual(connected, wait_for_state(Ctrl, connected, 40)),
    ?assertEqual([release_credit], [C || {conn_cast, C} <- conn_events(Conn)]),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% The accepting side holds no credit back. Its connection is told, so that
%% the listener keeps it at max_connections.
accepting_side_tells_its_connection_test() ->
    {Conn, Ctrl} = handshaking_controller(),
    _ = conn_events(Conn),
    Ctrl ! {handshake_complete, 'b@host'},
    ?assertEqual(connected, wait_for_state(Ctrl, connected, 40)),
    ?assertEqual([release_credit], [C || {conn_cast, C} <- conn_events(Conn)]),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%% What the controller has asked of the fake connection so far, in order.
%% The controller must have handled what the test sent it. The round trip
%% through the connection then puts all its reports in this mailbox.
conn_events(Conn) ->
    Sync = {sync, make_ref()},
    ok = gen_statem:call(Conn, Sync),
    conn_events_until({conn_call, Sync}).

conn_events_until(Last) ->
    receive
        Last -> [];
        {conn_cast, _} = Cast -> [Cast | conn_events_until(Last)];
        {conn_call, _} = Call -> [Call | conn_events_until(Last)]
    after 2000 -> error(no_sync)
    end.

dialing_data_stream_under_bound_is_buffered_test() ->
    {Conn, Ctrl} = dialing_controller(),
    Ctrl ! {quic, Conn, {stream_data, ?QUIC_DIST_DATA_STREAM_BASE + 1, filler(1000), false}},
    ?assertEqual(handshaking, current_state(Ctrl)),
    ?assert(is_process_alive(Ctrl)),
    gen_statem:stop(Ctrl),
    Conn ! stop.

down_reason(MRef) ->
    receive
        {'DOWN', MRef, process, _, Reason} -> Reason
    after 2000 -> still_alive
    end.

%%====================================================================
%% Client handoff
%%====================================================================

%% The whole client fix rests on this: ownership must move inside init/1,
%% not in the state_enter callback, so that the setup process's drain
%% cannot race the connection. An `after 0' receive proves the ownership
%% message was already in our mailbox when start_link/2 returned.
client_takes_ownership_before_start_link_returns_test() ->
    flush_owner_sets(),
    %% The fake connection holds the set_owner reply. If the swap were in
    %% the state_enter callback, start_link/2 would answer first and this
    %% mailbox would still be empty.
    Conn = fake_conn(self(), 150),
    {ok, Ctrl} = quic_dist_controller:start_link(Conn, client),
    Moved =
        receive
            {owner_set, Owner} -> Owner
        after 0 ->
            none
        end,
    ?assertEqual(Ctrl, Moved),
    gen_statem:stop(Ctrl),
    Conn ! stop.

%%====================================================================
%% Selective drain
%%====================================================================

%% Distribution events cross to the controller; an auth callback's own
%% stream data does not, because forward_pending_data/1 would feed it to
%% the VM's dist input. Exit signals the setup process still needs stay
%% where they are.
forward_owner_events_is_selective_test() ->
    Conn = self(),
    Parent = self(),
    Collector = spawn(fun() -> collect([], Parent) end),
    Timer = spawn(fun() -> ok end),
    Loser = spawn(fun() -> ok end),
    Drainer = spawn(fun() ->
        receive
            go -> ok
        end,
        N = quic_dist_controller:adopt_owner_events(Conn, Collector),
        Left = element(2, process_info(self(), messages)),
        Parent ! {drained, N, Left}
    end),
    Drainer ! {quic, Conn, {stream_opened, ?QUIC_DIST_CONTROL_STREAM}},
    Drainer ! {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, <<"name">>, false}},
    Drainer ! {quic, Conn, {stream_data, ?USER_STREAM_THRESHOLD_SERVER, <<"auth">>, true}},
    Drainer ! {'EXIT', Timer, setup_timer_timeout},
    Drainer ! {'EXIT', Loser, remarked},
    Drainer ! {quic, Conn, {session_ticket, <<"t">>}},
    Drainer ! go,

    {N, Left} =
        receive
            {drained, Count, Rest} -> {Count, Rest}
        after 2000 ->
            {timeout, []}
        end,
    ?assertEqual(3, N),
    ?assertEqual(
        [
            {'EXIT', Timer, setup_timer_timeout},
            {'EXIT', Loser, remarked},
            {quic, Conn, {stream_data, ?USER_STREAM_THRESHOLD_SERVER, <<"auth">>, true}}
        ],
        lists:sort(Left)
    ),

    Collector ! flush,
    Forwarded =
        receive
            {collected, Msgs} -> Msgs
        after 2000 ->
            []
        end,
    ?assertEqual(
        [
            {quic, Conn, {stream_opened, ?QUIC_DIST_CONTROL_STREAM}},
            {quic, Conn, {stream_data, ?QUIC_DIST_CONTROL_STREAM, <<"name">>, false}},
            {quic, Conn, {session_ticket, <<"t">>}}
        ],
        Forwarded
    ).

collect(Acc, Parent) ->
    receive
        flush -> Parent ! {collected, lists:reverse(Acc)};
        Msg -> collect([Msg | Acc], Parent)
    end.

%%====================================================================
%% Helpers
%%====================================================================

current_state(Pid) ->
    {State, _Data} = sys:get_state(Pid),
    State.

wait_for_state(_Pid, Want, 0) ->
    {timeout, Want};
wait_for_state(Pid, Want, N) ->
    case current_state(Pid) of
        Want ->
            Want;
        _ ->
            timer:sleep(25),
            wait_for_state(Pid, Want, N - 1)
    end.

flush_owner_sets() ->
    receive
        {owner_set, _} -> flush_owner_sets()
    after 0 ->
        ok
    end.

got(Msg) ->
    receive
        Msg -> true
    after 0 ->
        false
    end.
