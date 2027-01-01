%%% Builds and inspects quic_connection #state{} values for unit tests.
%%% quic_connection is compiled with export_all under TEST, so tests call
%%% its internal functions directly; state builders and accessors go here.
-module(quic_connection_test_support).

-include_lib("quic/include/quic.hrl").
-include_lib("quic/include/quic_qlog.hrl").
-include_lib("quic/src/quic_connection_state.hrl").

-export([
    state_owing_ack/2,
    datagrams_sent/1,
    state_with_loss/1,
    state_with_loss/2,
    state_get/2,
    state_set/3,
    check_flow_control/6,
    queue_blocked_send/5,
    complete_migration/3,
    app_recv_state/2,
    recv_stream_state/4,
    add_recv_stream/3,
    spin_state/1,
    spin_state_for/2,
    state_with_secret/1,
    state_for_reset/3,
    state_amp/2,
    amp_counters/1,
    pending_hs/2,
    state_sending/1,
    state_for_role/1,
    state_for_client/1,
    state_with_keys/1,
    with_keys_and_socket/1,
    server_with_peer_cid/1,
    confirmed/1,
    pending_peer_path/1,
    old_path/1,
    waited_for/1,
    waited_for/2,
    age_old_path_probe/2,
    zero_rtt_client/1,
    next_app_pn/1,
    after_own_key_update/1,
    key_phase/1,
    client_with_preferred_address/1,
    datagrams/1,
    idle_owner/0,
    alt_paths/1,
    state_with_send_stream/3,
    state_with_send_streams/1,
    close_reason/1,
    state_for_server/3,
    state_with_pn_app/2,
    state_with_sent_pns/2,
    recv_summary/2,
    state_closing/2,
    state_with_socket/2,
    state_in_recv_pass/1,
    state_coalescing/2,
    pacing_timer/1,
    pending_delivery/1,
    finish_recv_pass/1,
    coalesce_small_stream/1,
    coalesce_small_stream/3,
    zero_byte_fin_in_queue/0,
    decimate_initial_state/0,
    decimate_step/1,
    decimate_on_timer_fire/1,
    maybe_send_ack_app/2,
    classify_recv_trigger/2,
    loss_state/1,
    update_spin_from_recv/3,
    state_for_cid_limit/1,
    requeued_offsets/1,
    state_before_initial/2,
    peer_cids/1,
    await_spare_cid/2,
    local_cids/1,
    next_local_cid_seq/1,
    cid_reissue_timer/1,
    pending_frames/1,
    drop_pending/1,
    ack_counters/1,
    state_for_admission/4,
    send_snapshot/2,
    datagrams_out/1,
    queue_head/1,
    queue_stream/4,
    queued_entries/1,
    parked_entries/1,
    state_with_send_windows/2,
    state_with_stream_limits/3,
    recv_max_data/2,
    send_queue_full_refusals/1,
    state_for_manual_recv/2,
    state_for_peer_streams/2,
    with_alpn_handler/2,
    manual_tracked/2,
    stream_recv/2,
    max_data_local/1,
    state_wanting_send_ready/2,
    send_ready_wanted/1,
    handshake_with_timeouts/3,
    state_for_datagram/2,
    app_packets_sent/1,
    connection_stats/1,
    state_receiving_datagrams/1,
    offered_ticket/1
]).

%% Update the spin-bit tracking state from a received 1-RTT packet.
%% RFC 9000 §17.4 only updates on packets whose PN is greater than any
%% previously received on this path so that reorderings don't flip the
%% edge. The server reflects the received bit; the client inverts it.
%% Kept for the spin-bit unit tests and as the reference the fused
%% record_app_recv/4 is checked against.
update_spin_from_recv(
    FirstByte, PN, #state{spin_recv_largest_pn = Largest, cfg = #conn_cfg{role = Role}} = State
) when PN > Largest ->
    RecvSpin = (FirstByte bsr 5) band 1,
    Outgoing =
        case (State#state.cfg)#conn_cfg.spin_bit_enabled of
            false -> State#state.spin_outgoing;
            true when Role =:= client -> 1 - RecvSpin;
            true when Role =:= server -> RecvSpin
        end,
    State#state{
        spin_recv = RecvSpin,
        spin_recv_largest_pn = PN,
        spin_outgoing = Outgoing
    };
update_spin_from_recv(_FirstByte, _PN, State) ->
    State.

%% Inspect the spin-bit state of a #state{} from tests without
%% exposing the record definition.
-spec spin_state(#state{}) ->
    #{
        outgoing := 0 | 1,
        recv := 0 | 1,
        largest_pn := integer(),
        enabled := boolean()
    }.
spin_state(#state{
    spin_outgoing = O,
    spin_recv = R,
    spin_recv_largest_pn = L,
    cfg = #conn_cfg{
        spin_bit_enabled = E
    }
}) ->
    #{outgoing => O, recv => R, largest_pn => L, enabled => E}.

%% Minimal #state{} for spin-bit unit tests.
-spec spin_state_for(client | server, boolean()) -> #state{}.
spin_state_for(Role, Enabled) ->
    #state{cfg = #conn_cfg{role = Role, spin_bit_enabled = Enabled}}.

%% #state{} holding one peer-initiated stream at RecvOffset with the
%% given stream and connection receive credit, the caller as owner.
%% For the tests that run the lean stream-data path against the
%% general one.
-spec recv_stream_state(
    non_neg_integer(), non_neg_integer(), non_neg_integer(), non_neg_integer()
) -> #state{}.
recv_stream_state(StreamId, RecvOffset, StreamCredit, ConnCredit) ->
    Stream = #stream_state{
        id = StreamId,
        state = open,
        send_offset = 0,
        send_max_data = 0,
        send_fin = false,
        send_buffer = [],
        recv_offset = RecvOffset,
        recv_max_data = RecvOffset + StreamCredit,
        recv_fin = false,
        recv_buffer = gb_trees:empty(),
        final_size = undefined
    },
    #state{
        owner = self(),
        streams = #{StreamId => Stream},
        data_received = RecvOffset,
        max_data_local = RecvOffset + ConnCredit,
        recv_buffer_bytes = 0,
        cfg = #conn_cfg{
            role = server,
            fc_max_receive_window = ?DEFAULT_MAX_RECEIVE_WINDOW
        }
    }.

%% Add another peer-initiated stream at offset 0 to a test state.
-spec add_recv_stream(#state{}, non_neg_integer(), non_neg_integer()) -> #state{}.
add_recv_stream(#state{streams = Streams} = State, StreamId, StreamCredit) ->
    Stream = #stream_state{
        id = StreamId,
        state = open,
        send_offset = 0,
        send_max_data = 0,
        send_fin = false,
        send_buffer = [],
        recv_offset = 0,
        recv_max_data = StreamCredit,
        recv_fin = false,
        recv_buffer = gb_trees:empty(),
        final_size = undefined
    },
    State#state{streams = Streams#{StreamId => Stream}}.

%% Give a test state a 1-RTT PN space that has received 0..Largest.
-spec state_with_pn_app(#state{}, non_neg_integer()) -> #state{}.
state_with_pn_app(State, Largest) ->
    State#state{
        pn_app = #pn_space{
            next_pn = 0,
            largest_recv = Largest,
            recv_time = 0,
            ack_ranges = [{0, Largest}],
            ack_eliciting_in_flight = 0
        },
        transport_params = #{max_ack_delay => 25}
    }.

%% Packet numbers 0..NextPN-1 sent in every space.
-spec state_with_sent_pns(#state{}, non_neg_integer()) -> #state{}.
state_with_sent_pns(#state{hs = HS} = State, NextPN) ->
    Space = #pn_space{
        next_pn = NextPN,
        largest_recv = undefined,
        recv_time = undefined,
        ack_ranges = [],
        ack_eliciting_in_flight = 0
    },
    State#state{hs = HS#hs{pn_initial = Space, pn_handshake = Space}, pn_app = Space}.

%% The receive-side fields a batch-opened run is expected to move.
-spec recv_summary(#state{}, non_neg_integer()) -> map().
recv_summary(#state{pn_app = PN, streams = Streams} = State, StreamId) ->
    #{
        largest_recv => PN#pn_space.largest_recv,
        ack_ranges => PN#pn_space.ack_ranges,
        recv_offset => (maps:get(StreamId, Streams))#stream_state.recv_offset,
        data_received => State#state.data_received,
        packets_received => quic_connection:count(?C_PACKETS_RECEIVED, State),
        ack_elicited_count => State#state.ack_elicited_count,
        pend_deliver => State#state.pend_deliver,
        spin_recv_largest_pn => State#state.spin_recv_largest_pn,
        has_non_probing_frame => State#state.has_non_probing_frame
    }.

%% Minimal #state{} with a 1-RTT PN space, for the receive-bookkeeping
%% tests that run record_app_recv/4 against its unfused parts.
-spec app_recv_state(client | server, boolean()) -> #state{}.
app_recv_state(Role, SpinEnabled) ->
    S = decimate_initial_state(),
    S#state{cfg = (S#state.cfg)#conn_cfg{role = Role, spin_bit_enabled = SpinEnabled}}.

%% Minimal #state{} for stateless-reset tests.
-spec state_with_secret(binary() | undefined) -> #state{}.
state_with_secret(Secret) ->
    #state{cfg = #conn_cfg{stateless_reset_secret = Secret}}.

%% Minimal client #state{} for stateless-reset recognition tests: a current DCID
%% and an explicit peer CID pool.
-spec state_for_reset(binary(), quic_cid:pool(), binary() | undefined) -> #state{}.
state_for_reset(DCID, PeerCIDPool, Secret) ->
    #state{
        dcid = DCID,
        cid_pool_state = PeerCIDPool,
        cfg = #conn_cfg{
            role = client,
            stateless_reset_secret = Secret
        }
    }.

%% Minimal #state{} for pinning the anti-amplification accounting on the
%% batched receive path. The datagrams fed through it are junk the parser
%% drops, so only the accounting itself is exercised.
-spec state_amp(client | server, boolean()) -> #state{}.
state_amp(Role, Validated) ->
    #state{cfg = #conn_cfg{role = Role}, hs = #hs{address_validated = Validated}}.

-spec amp_counters(#state{}) -> #{atom() => non_neg_integer()}.
amp_counters(#state{hs = #hs{amp_rx = Rx, amp_tx = Tx}} = State) ->
    Deferred = length(pending_hs(State, initial)) + length(pending_hs(State, handshake)),
    #{amp_rx => Rx, amp_tx => Tx, deferred => Deferred}.

%% What a space still holds back, in the order it would be sent.
-spec pending_hs(#state{}, quic_loss:space()) -> [{iodata(), [term()]}].
pending_hs(#state{hs = #hs{pending_hs = Pending}}, Space) ->
    queue:to_list(maps:get(Space, Pending, queue:new())).

%% Minimal #state{} scoped to role for frame-dispatch tests.
-spec state_for_role(client | server) -> #state{}.
state_for_role(Role) ->
    #state{
        app_keys = undefined,
        max_streams_bidi_local = ?DEFAULT_MAX_STREAMS_BIDI,
        max_streams_uni_local = ?DEFAULT_MAX_STREAMS_UNI,
        cfg = #conn_cfg{
            role = Role
        }
    }.

%% A #state{} holding real Initial and Handshake keys, for the
%% key-discard hooks. The two key pairs are derived the same way; these
%% cases only care whether they are present.
-spec state_with_keys(client | server) -> #state{}.
state_with_keys(Role) ->
    Keys = quic_connection:derive_initial_keys(<<"discard-cid">>, ?QUIC_VERSION_1),
    #state{
        dcid = <<"peer-cid">>,
        cid_pool_state = peer_pool(<<"peer-cid">>),
        coalesce = true,
        app_keys = Keys,
        loss_state = quic_loss:new(),
        cc_state = quic_cc:new(#{}),
        cfg = #conn_cfg{
            role = Role,
            scid = <<"own-cid0">>
        },
        hs = #hs{
            pn_initial = empty_pn_space(),
            pn_handshake = empty_pn_space(),
            initial_keys = Keys,
            handshake_keys = Keys
        }
    }.

empty_pn_space() ->
    #pn_space{
        next_pn = 0,
        largest_recv = undefined,
        recv_time = undefined,
        ack_ranges = [],
        ack_eliciting_in_flight = 0
    }.

%% Keys, packet-number spaces and a real socket on top of State, so a
%% path that ends in a CONNECTION_CLOSE can actually send it.
-spec with_keys_and_socket(#state{}) -> #state{}.
with_keys_and_socket(State) ->
    #state{
        dcid = DCID,
        cid_pool_state = Pool,
        app_keys = AK,
        loss_state = LS,
        cc_state = CC,
        cfg = #conn_cfg{
            scid = SCID
        },
        hs = #hs{
            initial_keys = IK,
            handshake_keys = HK,
            pn_handshake = PNH
        }
    } = state_with_keys((State#state.cfg)#conn_cfg.role),
    state_sending(State#state{
        dcid = DCID,
        cid_pool_state = Pool,
        app_keys = AK,
        pn_app = PNH,
        loss_state = LS,
        cc_state = CC,
        cfg = (State#state.cfg)#conn_cfg{
            scid = SCID
        },
        hs = (State#state.hs)#hs{
            initial_keys = IK,
            handshake_keys = HK,
            pn_initial = PNH,
            pn_handshake = PNH,
            address_validated = true
        }
    }).

%% The handshake is confirmed, so the client's address is validated.
-spec confirmed(#state{}) -> #state{}.
confirmed(#state{hs = HS, loss_state = Loss} = S) ->
    S#state{
        hs = HS#hs{address_validated = true},
        loss_state = quic_loss:on_handshake_confirmed(Loss)
    }.

%% A sending server whose client uses DCID, with no spare CIDs from it.
-spec server_with_peer_cid(binary()) -> #state{}.
server_with_peer_cid(DCID) ->
    S0 = with_keys_and_socket(state_for_role(server)),
    S0#state{
        dcid = DCID,
        cid_pool_state = peer_pool(DCID),
        %% The client sends to one ID of ours, and what is read now goes to it.
        mig = #mig{peer_dcid = <<"own-cid0">>, pass_dcid = <<"own-cid0">>}
    }.

%% The IDs of a connection whose peer uses DCID, as its first Initial leaves
%% them (adopt_peer_scid/2).
peer_pool(DCID) ->
    quic_cid:set_initial_peer_cid(quic_cid:new(<<"own-cid0">>, 2), DCID, undefined).

-spec pending_peer_path(#state{}) -> #path_state{} | undefined.
pending_peer_path(#state{mig = #mig{pending_peer_validation = Path}}) -> Path.

-spec old_path(#state{}) -> #path_state{} | undefined.
old_path(#state{mig = #mig{old_path_validation = Path}}) -> Path.

%% An owner that takes what it is told and does nothing, for as long as the
%% calling test runs.
-spec idle_owner() -> pid().
idle_owner() ->
    Test = self(),
    spawn(fun() ->
        Ref = monitor(process, Test),
        receive
            {'DOWN', Ref, process, _, _} -> ok
        end
    end).

%% The datagrams Sock was sent before this call. A marker sent behind them
%% tells when all are in, however long the host holds loopback UDP.
-spec datagrams(gen_udp:socket()) -> [binary()].
datagrams(Sock) ->
    Marker = crypto:strong_rand_bytes(16),
    {ok, {IP, Port}} = inet:sockname(Sock),
    {ok, Sender} = gen_udp:open(0, [binary, {ip, IP}]),
    ok = gen_udp:send(Sender, IP, Port, Marker),
    {ok, [{active, Active}]} = inet:getopts(Sock, [active]),
    Received = datagrams(Sock, Marker, Active),
    gen_udp:close(Sender),
    Received.

datagrams(Sock, Marker, Active) ->
    Datagram =
        case Active of
            false ->
                {ok, {_, _, D}} = gen_udp:recv(Sock, 0, 10000),
                D;
            true ->
                receive
                    {udp, Sock, _, _, D} -> D
                after 10000 -> error(marker_lost)
                end
        end,
    case Datagram of
        Marker -> [];
        _ -> [Datagram | datagrams(Sock, Marker, Active)]
    end.

%% The process a connection waits for before it grants streams: of a live
%% one, or of a server with Listener once quic_h3 has named App.
-spec waited_for(pid()) -> boolean() | pid().
waited_for(Conn) ->
    {_, #state{hold_peer_streams = Hold}} = sys:get_state(Conn),
    Hold.

-spec waited_for(pid(), pid()) -> boolean() | pid().
waited_for(App, Listener) ->
    S = state_for_role(server),
    {keep_state, #state{hold_peer_streams = Hold}} = quic_connection:handle_common_event(
        cast, {hold_peer_streams, App}, idle, S#state{
            cfg = (S#state.cfg)#conn_cfg{listener = Listener}
        }
    ),
    Hold.

%% Moves the last challenge to an old path Ms into the past.
-spec age_old_path_probe(non_neg_integer(), #state{}) -> #state{}.
age_old_path_probe(Ms, #state{mig = #mig{old_path_probe = {SentAt, Path}} = Mig} = State) ->
    State#state{mig = Mig#mig{old_path_probe = {SentAt - Ms, Path}}};
age_old_path_probe(_Ms, State) ->
    State.
%% A connection whose own key update to phase 1 the peer has confirmed:
%% the previous keys are still held, and packets up to Largest arrived.
-spec after_own_key_update(non_neg_integer()) -> #state{}.
after_own_key_update(Largest) ->
    S0 = state_with_pn_app(state_with_keys(server), Largest),
    Old = S0#state.app_keys,
    S1 = S0#state{
        key_state = #key_update_state{
            current_phase = 0,
            current_keys = Old,
            client_app_secret = binary:copy(<<1>>, 32),
            server_app_secret = binary:copy(<<2>>, 32),
            update_state = idle
        }
    },
    S2 = quic_connection:initiate_key_update(S1),
    S2#state{key_state = (S2#state.key_state)#key_update_state{update_state = idle}}.

-spec key_phase(#state{}) -> 0 | 1.
key_phase(#state{key_state = #key_update_state{current_phase = P}}) -> P.

%% A sending client whose server offered a preferred address on IPv4,
%% with the handshake confirmed or not.
-spec client_with_preferred_address(boolean()) -> #state{}.
client_with_preferred_address(Confirmed) ->
    %% The server's address, not the preferred one it gives below.
    S0 = (with_keys_and_socket(state_for_role(client)))#state{remote_addr = {{127, 0, 0, 2}, 9}},
    Pool0 = quic_cid:new(<<"own-cid0">>, 2),
    Pool = quic_cid:set_initial_peer_cid(Pool0, S0#state.dcid, undefined),
    Loss =
        case Confirmed of
            true -> quic_loss:on_handshake_confirmed(quic_loss:new());
            false -> quic_loss:new()
        end,
    PA = #preferred_address{
        ipv4_addr = {127, 0, 0, 1},
        ipv4_port = 9,
        ipv6_addr = {0, 0, 0, 0, 0, 0, 0, 1},
        ipv6_port = 9,
        cid = <<"pref-cid">>,
        stateless_reset_token = binary:copy(<<7>>, 16)
    },
    quic_connection:record_preferred_address(
        PA, S0#state{cid_pool_state = Pool, loss_state = Loss}
    ).

-spec alt_paths(#state{}) -> [#path_state{}].
alt_paths(#state{mig = #mig{alt_paths = Paths}}) -> Paths.

%% A connected sender that has received packets 0..4 and owes their ACK:
%% Count ack-eliciting packets since the last ACK, timer armed or not.
-spec state_owing_ack(non_neg_integer(), boolean()) -> #state{}.
state_owing_ack(Count, TimerArmed) ->
    S = state_sending(state_with_keys(client)),
    PN = (S#state.hs)#hs.pn_handshake,
    S#state{
        coalesce = false,
        pn_app = PN#pn_space{largest_recv = 4, ack_ranges = [{0, 4}]},
        ack_elicited_count = Count,
        ack_timer =
            case TimerArmed of
                true -> make_ref();
                false -> undefined
            end
    }.

%% Like state_with_send_stream/3 with one open send stream per id, and
%% coalescing off, as before entering `connected'.
-spec state_with_send_streams([non_neg_integer()]) -> #state{}.
state_with_send_streams(Sids) ->
    S0 = state_with_send_stream(0, 0, false),
    #stream_state{} = Template = maps:get(0, S0#state.streams),
    S0#state{
        coalesce = false,
        streams = maps:from_list([{Sid, Template#stream_state{id = Sid}} || Sid <- Sids])
    }.

%% A connection with one local stream whose send side is at SendOffset,
%% with its FIN already sent or not, and room in both windows.
-spec state_with_send_stream(non_neg_integer(), non_neg_integer(), boolean()) -> #state{}.
state_with_send_stream(StreamId, SendOffset, SendFin) ->
    Stream = #stream_state{
        id = StreamId,
        state = open,
        send_offset = SendOffset,
        send_max_data = 1000000,
        send_fin = SendFin,
        send_buffer = [],
        recv_offset = 0,
        recv_max_data = 1000000,
        recv_fin = false,
        recv_buffer = gb_trees:empty(),
        final_size = undefined
    },
    S = state_sending(state_with_keys(client)),
    S#state{
        pn_app = (S#state.hs)#hs.pn_handshake,
        streams = #{StreamId => Stream},
        max_data_remote = 1000000,
        data_sent = SendOffset
    }.

%% A client holding 0-RTT keys with the given streams open. The keys
%% are what send_client_hello/1 derives: the pair's second element is
%% the early secret, a binary (RFC 9001 Section 4.6), not a second key
%% record.
-spec zero_rtt_client([non_neg_integer()]) -> #state{}.
zero_rtt_client([First | _] = StreamIds) ->
    S = state_with_send_stream(First, 0, false),
    #{First := Stream} = S#state.streams,
    {ClientKeys, _} = quic_connection:derive_initial_keys(<<"early-cid">>, ?QUIC_VERSION_1),
    EarlySecret = binary:copy(<<7>>, 32),
    S#state{
        loss_state = quic_loss:new(),
        cc_state = quic_cc:new(#{}),
        streams = maps:from_list([{Id, Stream#stream_state{id = Id}} || Id <- StreamIds]),
        hs = (S#state.hs)#hs{early_keys = {ClientKeys, EarlySecret}}
    }.

-spec next_app_pn(#state{}) -> non_neg_integer().
next_app_pn(#state{pn_app = #pn_space{next_pn = PN}}) -> PN.

-spec state_for_client({inet:ip_address(), inet:port_number()}) -> #state{}.
%% A sending Role mid-handshake, 1-RTT keys but nothing confirmed, its
%% peer's address validated, owned by the caller, last heard from now.
-spec handshake_with_timeouts(client | server, non_neg_integer(), timeout()) -> #state{}.
handshake_with_timeouts(Role, Idle, Disconnect) ->
    #state{cfg = Cfg, hs = HS} = S = with_keys_and_socket(state_for_role(Role)),
    S#state{
        owner = self(),
        transport_params = #{},
        last_activity = erlang:monotonic_time(millisecond),
        cfg = Cfg#conn_cfg{idle_timeout = Idle, disconnect_timeout = Disconnect},
        hs = HS#hs{pn_initial = empty_pn_space(), address_validated = true}
    }.

state_for_client(RemoteAddr) ->
    #state{
        app_keys = undefined,
        remote_addr = RemoteAddr,
        cfg = #conn_cfg{role = client, scid = <<"own-cid0">>}
    }.

-spec state_for_server(
    {inet:ip_address(), inet:port_number()},
    binary() | undefined,
    binary()
) -> #state{}.
state_for_server(RemoteAddr, Secret, ODCID) ->
    #state{
        app_keys = undefined,
        remote_addr = RemoteAddr,
        cfg = #conn_cfg{
            role = server,
            scid = <<"own-cid0">>,
            stateless_reset_secret = Secret,
            original_dcid = ODCID
        }
    }.

-spec close_reason(#state{}) -> term().
close_reason(#state{close_reason = R}) -> R.

-spec state_closing(#state{}, term()) -> #state{}.
state_closing(State, Reason) -> State#state{close_reason = Reason}.

-spec state_with_socket(#state{}, gen_udp:socket()) -> #state{}.
state_with_socket(State, Socket) -> State#state{socket = Socket}.

%% A state whose sends reach a real socket, aimed at the discard port.
%% Tests that assert a packet went out need the send to succeed rather
%% than fall over a missing socket; the socket is owned by the calling
%% test process and goes with it.
-spec state_sending(#state{}) -> #state{}.
state_sending(State) ->
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    State#state{socket = Socket, remote_addr = {{127, 0, 0, 1}, 9}}.

%% Minimal #state{} carrying a caller-supplied loss tracker, for tests
%% that need to observe what an incoming frame does to it.
state_get(#state{} = S, pto_timer) -> S#state.pto_timer;
state_get(#state{} = S, loss_state) -> S#state.loss_state;
state_get(#state{} = S, pto_scheduled_at) -> S#state.pto_scheduled_at;
state_get(#state{} = S, dcid) -> S#state.dcid;
state_get(#state{} = S, app_keys) -> S#state.app_keys;
state_get(#state{key_state = K}, prev_app_keys) -> K#key_update_state.prev_keys;
state_get(#state{} = S, initial_keys) -> (S#state.hs)#hs.initial_keys;
state_get(#state{} = S, handshake_keys) -> (S#state.hs)#hs.handshake_keys;
state_get(#state{} = S, initial_next_pn) -> ((S#state.hs)#hs.pn_initial)#pn_space.next_pn;
state_get(#state{} = S, handshake_next_pn) -> ((S#state.hs)#hs.pn_handshake)#pn_space.next_pn;
state_get(#state{} = S, packets_sent) -> quic_connection:count(?C_PACKETS_SENT, S);
state_get(#state{} = S, amp_tx) -> (S#state.hs)#hs.amp_tx;
state_get(#state{} = S, pacing_timer) -> S#state.pacing_timer;
state_get(#state{} = S, cc_state) -> S#state.cc_state;
state_get(#state{} = S, send_queue_version) -> S#state.send_queue_version.

state_set(#state{} = S, loss_state, V) ->
    S#state{loss_state = V};
state_set(#state{} = S, send_queue_bytes, V) ->
    S#state{send_queue_bytes = V};
state_set(#state{} = S, pto_scheduled_at, V) ->
    S#state{pto_scheduled_at = V};
state_set(#state{} = S, peer_active_cid_limit, V) ->
    S#state{cid_pool_state = quic_cid:set_peer_active_limit(S#state.cid_pool_state, V)};
state_set(#state{} = S, dcid, V) ->
    S#state{dcid = V};
state_set(#state{} = S, version, V) ->
    S#state{version = V};
state_set(#state{} = S, supported_versions, V) ->
    S#state{cfg = (S#state.cfg)#conn_cfg{supported_versions = V}};
state_set(#state{} = S, initial_keys_alt, V) ->
    S#state{hs = (S#state.hs)#hs{initial_keys_alt = V}};
state_set(#state{} = S, retry_scid, V) ->
    S#state{hs = (S#state.hs)#hs{retry_scid = V}};
state_set(#state{} = S, transport_params, V) ->
    S#state{transport_params = V};
state_set(#state{} = S, cc_state, V) ->
    S#state{cc_state = V};
state_set(#state{} = S, hs_probe, V) ->
    S#state{hs = (S#state.hs)#hs{hs_probe = V}};
state_set(#state{} = S, address_validated, V) ->
    S#state{hs = (S#state.hs)#hs{address_validated = V}};
state_set(#state{} = S, amp_rx, V) ->
    S#state{hs = (S#state.hs)#hs{amp_rx = V}};
state_set(#state{} = S, tls_state, V) ->
    S#state{hs = (S#state.hs)#hs{tls_state = V}};
state_set(#state{} = S, pto_space, V) ->
    S#state{pto_space = V};
state_set(#state{} = S, socket, V) ->
    S#state{socket = V};
state_set(#state{} = S, remote_addr, V) ->
    S#state{remote_addr = V};
state_set(#state{} = S, app_next_pn, V) ->
    S#state{pn_app = (S#state.pn_app)#pn_space{next_pn = V}};
state_set(#state{hs = #hs{pn_initial = PN} = HS} = S, initial_ack_ranges, V) ->
    S#state{hs = HS#hs{pn_initial = PN#pn_space{ack_ranges = V}}}.

%% A #state{} carrying a loss tracker, for the space whose timer is
%% under test. The application space is only reachable once the handshake
%% is confirmed (RFC 9002 Section 6.2.1), so asking for `app' confirms it.
-spec state_with_loss(quic_loss:loss_state(), quic_loss:space()) -> #state{}.
state_with_loss(LossState, app) ->
    state_with_loss(quic_loss:on_handshake_confirmed(LossState));
state_with_loss(LossState, _Space) ->
    state_with_loss(LossState).

-spec state_with_loss(quic_loss:loss_state()) -> #state{}.
state_with_loss(LossState) ->
    #state{
        app_keys = undefined,
        loss_state = LossState,
        cc_state = quic_cc:new(#{}),
        cfg = #conn_cfg{
            role = client
        }
    }.

%% Read the loss tracker back out without exposing the record.
-spec loss_state(#state{}) -> quic_loss:loss_state().
loss_state(#state{loss_state = L}) -> L.

%% Test helper for check_send_queue_flow_control/3.
%% Wraps the internal function to avoid exposing #state{} record.
%% RFC 9000 Section 4.1: Connection-level flow control (max_data)
%% RFC 9000 Section 4.2: Stream-level flow control (max_stream_data)
check_flow_control(StreamId, Offset, DataSize, MaxDataRemote, DataSent, StreamsMap) ->
    Streams = maps:map(
        fun(_K, {SendMaxData, SendOffset}) ->
            #stream_state{send_max_data = SendMaxData, send_offset = SendOffset}
        end,
        StreamsMap
    ),
    State = #state{
        max_data_remote = MaxDataRemote,
        data_sent = DataSent,
        streams = Streams
    },
    quic_connection:check_send_queue_flow_control(StreamId, Offset, DataSize, State).

%% Test helper for queue_blocked_send/6. A send the peer's window has no
%% room for must be queued, not dropped, and the stream offset must
%% advance so later sends order behind it.
%% Returns {ok, NewSendOffset, QueuedCount} | {error, Reason}.
queue_blocked_send(StreamId, Offset, Data, Fin, SendOffset) ->
    Stream = #stream_state{send_offset = SendOffset, send_max_data = 0},
    State = #state{streams = #{StreamId => Stream}},
    case
        quic_connection:queue_blocked_send(StreamId, Offset, Data, Fin, iolist_size(Data), State)
    of
        {ok, S2} ->
            #{StreamId := S} = S2#state.streams,
            {ok, S#stream_state.send_offset, S2#state.send_queue_count};
        Error ->
            Error
    end.

%% Test helper for complete_migration/2.
%% Tests that path_changed notification is sent to owner on active migration.
%% Returns {ok, notified} if notification was sent, {ok, not_notified} for NAT rebinding.
-spec complete_migration(
    Owner :: pid(),
    OldPath :: #path_state{} | undefined,
    NewPath :: #path_state{}
) -> {ok, notified | not_notified}.
complete_migration(Owner, OldPath, NewPath) ->
    %% Create minimal state for testing
    State = #state{
        owner = Owner,
        current_path = OldPath,
        %% Minimal required fields for complete_migration
        cc_state = quic_cc:new(#{}),
        pmtu_state = quic_pmtu:new(),
        pmtu_probe_timer = undefined,
        pmtu_raise_timer = undefined,
        mig = #mig{
            alt_paths = []
        }
    },
    %% Call complete_migration - it will send message to Owner if active migration
    _ = quic_connection:complete_migration(NewPath, State),
    %% Check if owner received the notification, of these addresses: other
    %% tests can leave theirs in the same mailbox.
    Old =
        case OldPath of
            undefined -> undefined;
            #path_state{remote_addr = Addr} -> Addr
        end,
    New = NewPath#path_state.remote_addr,
    receive
        {quic, _, {path_changed, Old, New}} -> {ok, notified}
    after 0 ->
        {ok, not_notified}
    end.

%% Exercise dequeue_small_stream_frame_tuple/1 on a crafted #state{} that
%% has a single small stream frame queued, and return the resulting
%% counters. Used by the regression test for the coalesce-path
%% accounting fix.
-spec coalesce_small_stream(non_neg_integer()) ->
    #{
        dequeued := boolean(),
        send_queue_bytes := non_neg_integer(),
        send_queue_count := non_neg_integer(),
        send_queue_version := non_neg_integer()
    }.
%% Regression helper: simulate an empty FIN-only send (iodata <<>>,
%% Fin=true) that was queued while the connection was pacing/cwnd-blocked.
%% Demonstrates why the fast-path emptiness check must use
%% send_queue_count and not send_queue_bytes: with a FIN-only entry
%% present, send_queue_bytes is 0 but the queue is non-empty.
-spec zero_byte_fin_in_queue() ->
    #{
        empty_by_count := boolean(),
        empty_by_bytes := boolean(),
        queue_empty := boolean()
    }.
zero_byte_fin_in_queue() ->
    Entry = {stream_data, 0, 0, <<>>, true, 0},
    State = #state{
        send_waiting = quic_stream_queue:in(Entry, 3, quic_stream_queue:new()),
        send_queue_bytes = 0,
        send_queue_count = 1,
        send_queue_version = 1
    },
    #{
        empty_by_count => (State#state.send_queue_count =:= 0),
        empty_by_bytes => (State#state.send_queue_bytes =:= 0),
        queue_empty => quic_connection:next_to_send(State) =:= empty
    }.

coalesce_small_stream(DataSize) ->
    coalesce_small_stream(DataSize, 1000000, 1000000).

%% As coalesce_small_stream/1, with the peer's stream and connection
%% windows set to StreamWindow and ConnWindow bytes past what was sent.
coalesce_small_stream(DataSize, StreamWindow, ConnWindow) ->
    Data = binary:copy(<<0>>, DataSize),
    Entry = {stream_data, 0, 0, Data, false, DataSize},
    State0 = #state{
        send_waiting = quic_stream_queue:in(Entry, 3, quic_stream_queue:new()),
        send_queue_bytes = DataSize,
        send_queue_count = 1,
        send_queue_version = 1,
        streams = #{0 => #stream_state{id = 0, send_max_data = StreamWindow}},
        max_data_remote = ConnWindow,
        data_sent = 0,
        cc_state = quic_cc:new()
    },
    case quic_connection:dequeue_small_stream_frame_tuple(0, State0) of
        {ok, _FrameTuple,
            #state{
                send_queue_bytes = NewBytes,
                send_queue_count = NewCount,
                send_queue_version = NewVersion,
                data_sent = Sent
            },
            _CCState} ->
            #{
                dequeued => true,
                send_queue_bytes => NewBytes,
                send_queue_count => NewCount,
                send_queue_version => NewVersion,
                data_sent => Sent
            };
        {none, _} ->
            #{
                dequeued => false,
                send_queue_bytes => DataSize,
                send_queue_count => 1,
                send_queue_version => 1,
                data_sent => 0
            }
    end.

%% Initial #state{} for ACK-decimation unit tests. ack_ranges is
%% intentionally empty so send_app_ack/1 short-circuits without a
%% full pn_space + encrypt keys; tests observe the decimation
%% state transitions, not the actual ACK packet on the wire.
-spec decimate_initial_state() -> #state{}.
decimate_initial_state() ->
    PN = #pn_space{
        next_pn = 0,
        largest_recv = undefined,
        recv_time = undefined,
        ack_ranges = [],
        ack_eliciting_in_flight = 0
    },
    #state{
        pn_app = PN,
        transport_params = #{max_ack_delay => 25},
        ack_elicited_count = 0,
        ack_timer = undefined
    }.

%% Run one ack-eliciting-packet step through maybe_decimate_app_ack/1
%% and return the observable decimation fields.
-spec decimate_step(#state{}) ->
    {#state{}, #{
        ack_elicited_count := non_neg_integer(),
        ack_timer_armed := boolean()
    }}.
decimate_step(State) ->
    NewState = quic_connection:maybe_decimate_app_ack(State),
    {NewState, #{
        ack_elicited_count => NewState#state.ack_elicited_count,
        ack_timer_armed => NewState#state.ack_timer =/= undefined
    }}.

%% Mark the state as inside a connected-state receive pass, as the
%% datagram handlers do before processing a train.
-spec state_in_recv_pass(#state{}) -> #state{}.
state_in_recv_pass(State) ->
    State#state{recv_pass = true}.

-spec pacing_timer(#state{}) -> undefined | reference().
pacing_timer(#state{pacing_timer = Ref}) -> Ref.

-spec state_coalescing(#state{}, boolean()) -> #state{}.
state_coalescing(State, On) ->
    State#state{cfg = (State#state.cfg)#conn_cfg{delivery_coalescing = On}}.

-spec pending_delivery(#state{}) -> none | {non_neg_integer(), [binary()], boolean()}.
pending_delivery(#state{pend_deliver = P}) -> P.

%% A client state for connection-id tests, holding the peer's initial CID
%% as sequence 0 and accepting Limit of the peer's CIDs.
%%
%% `coalesce' is on so RETIRE_CONNECTION_ID frames accumulate in the
%% pending packet instead of reaching send_app_packet_now/3, which
%% matches `app_keys' in its head and would fail on a state with no
%% keys installed.
-spec state_for_cid_limit(non_neg_integer()) -> #state{}.
state_for_cid_limit(Limit) ->
    DCID = <<"peer-cid">>,
    SCID = <<"own-cid0">>,
    #state{
        app_keys = undefined,
        coalesce = true,
        dcid = DCID,
        %% Both pools carry sequence 0 the way the init paths build them:
        %% the peer's handshake CID and our own. Leaving our pool empty
        %% would let issuance look one CID short of the peer's limit.
        cid_pool_state = quic_cid:set_initial_peer_cid(quic_cid:new(SCID, Limit), DCID, undefined),
        cfg = #conn_cfg{
            role = client,
            scid = SCID
        }
    }.

%% With the burst budget spent, hand a remainder at offset 0 to the
%% chunked send step while a later chunk (offset 1000) is already queued
%% on the same stream. Returns the offsets in the order the queue will
%% send them. Where is the requeue position the caller computed: front
%% for a remainder coming off the queue, back for a fresh send.
-spec requeued_offsets(front | back) -> [non_neg_integer()].
requeued_offsets(Where) ->
    S0 = #state{
        streams = #{0 => #stream_state{}},
        burst_sent = 1,
        cfg = #conn_cfg{
            burst_budget = 1
        }
    },
    S1 = quic_connection:queue_stream_data(0, 1000, <<0:8000>>, false, S0, back),
    Ctx = {chunked_ctx, 1200, 1200, <<>>, <<>>, Where},
    {S2, 0} = quic_connection:send_stream_chunked_step(0, 0, <<0:8000>>, false, S1, 0, Ctx),
    %% The step arms a zero-delay continuation by messaging this process.
    receive
        {timeout, _, pacing_timeout} -> ok
    after 0 -> ok
    end,
    [Offset || {_, Offset, _} <- queued_entries(S2)].

%% A state that has not yet seen the peer's Initial: the peer pool is
%% empty, as both init paths leave it. Sequence 0 must come from
%% quic_connection:adopt_peer_scid/2, never from the fixture.
-spec state_before_initial(client | server, non_neg_integer()) -> #state{}.
state_before_initial(Role, Limit) ->
    DCID =
        case Role of
            server -> <<>>;
            client -> <<"orig-dcid">>
        end,
    #state{
        app_keys = undefined,
        coalesce = true,
        dcid = DCID,
        cid_pool_state = quic_cid:new(<<"own-cid0">>, Limit),
        cfg = #conn_cfg{
            role = Role,
            original_dcid = DCID,
            scid = <<"own-cid0">>
        }
    }.

%% The peer CIDs we currently hold, newest first.
-spec peer_cids(#state{}) -> [#cid_entry{}].
peer_cids(#state{cid_pool_state = Pool}) -> quic_cid:peer_entries(Pool).

%% Wait until a connection holds a peer CID it can migrate onto.
%%
%% RFC 9000 Section 9.5 forbids reusing a CID on a new path, so
%% `quic:migrate/1' refuses until the peer's NEW_CONNECTION_ID arrives,
%% which is shortly after `connected' rather than before it.
-spec await_spare_cid(pid(), non_neg_integer()) -> boolean().
await_spare_cid(Conn, BudgetMs) ->
    quic_test_wait:until(
        fun() ->
            {_StateName, Data} = sys:get_state(Conn),
            length([E || #cid_entry{status = active} = E <- peer_cids(Data)]) > 1
        end,
        BudgetMs
    ).

%% Frames queued in the pending coalesced packet, in send order.
-spec pending_frames(#state{}) -> [term()].
pending_frames(#state{pend_frames = Frames}) -> lists:reverse(Frames).

-spec drop_pending(#state{}) -> #state{}.
drop_pending(#state{} = S) -> S#state{pend_payload = [], pend_frames = [], pend_size = 0}.

%% The CIDs we have issued, including sequence 0.
-spec local_cids(#state{}) -> [#cid_entry{}].
local_cids(#state{cid_pool_state = Pool}) -> quic_cid:local_entries(Pool).

-spec next_local_cid_seq(#state{}) -> non_neg_integer().
next_local_cid_seq(#state{cid_pool_state = #cid_pool_state{next_local_seq = Next}}) -> Next.

-spec cid_reissue_timer(#state{}) -> reference() | undefined.
cid_reissue_timer(#state{cid_reissue_timer = Ref}) -> Ref.

%% ACK bookkeeping, for the functions that take and return #state{}.
%% The timer reference comes back raw so a test can tell "still the same
%% timer" from "armed a second one".
-spec ack_counters(#state{}) ->
    #{
        ack_sent := non_neg_integer(),
        ack_elicited_count := non_neg_integer(),
        ack_timer := undefined | reference()
    }.
ack_counters(#state{ack_elicited_count = Count, ack_timer = Timer} = S) ->
    #{
        ack_sent => quic_connection:count(?C_ACK_SENT, S),
        ack_elicited_count => Count,
        ack_timer => Timer
    }.

%% End a receive pass as the datagram handlers do and return the
%% observable decimation fields.
-spec finish_recv_pass(#state{}) ->
    {#state{}, #{
        ack_elicited_count := non_neg_integer(),
        ack_timer_armed := boolean(),
        recv_pass := boolean()
    }}.
finish_recv_pass(State) ->
    NewState = quic_connection:flush_event(quic_connection:flush_recv_pass(State), pass),
    {NewState, #{
        ack_elicited_count => NewState#state.ack_elicited_count,
        ack_timer_armed => NewState#state.ack_timer =/= undefined,
        recv_pass => NewState#state.recv_pass
    }}.

%% Simulate the delayed-ack timer firing by routing through
%% send_app_ack/1 (which clears the decimation state). Returns the
%% post-fire state fields for assertion.
-spec decimate_on_timer_fire(#state{}) ->
    #{
        ack_elicited_count := non_neg_integer(),
        ack_timer_armed := boolean()
    }.
decimate_on_timer_fire(State) ->
    NewState = quic_connection:send_app_ack(State),
    #{
        ack_elicited_count => NewState#state.ack_elicited_count,
        ack_timer_armed => NewState#state.ack_timer =/= undefined
    }.

%% Run `quic_connection:maybe_send_ack(app, Frames, State)' under a given
%% `last_recv_trigger' and return the observable post-state so tests
%% can assert reordered → immediate ACK, sequential → decimate.
-spec maybe_send_ack_app(sequential | reordered, #state{}) ->
    #{
        ack_elicited_count := non_neg_integer(),
        ack_timer_armed := boolean()
    }.
maybe_send_ack_app(Trigger, State) ->
    Frame = {stream, 0, 0, <<"x">>, false},
    NewState = quic_connection:maybe_send_ack(app, [Frame], State#state{last_recv_trigger = Trigger}),
    #{
        ack_elicited_count => NewState#state.ack_elicited_count,
        ack_timer_armed => NewState#state.ack_timer =/= undefined
    }.

%% Expose `classify_recv_trigger/2' for direct unit coverage of the
%% sequential / reordered classifier without going through the full
%% receive path.
-spec classify_recv_trigger(non_neg_integer(), non_neg_integer() | undefined) ->
    sequential | reordered.
classify_recv_trigger(PN, LargestRecv) ->
    quic_connection:classify_recv_trigger(PN, #pn_space{largest_recv = LargestRecv}).

%% Datagrams a live connection's socket has written, as the OS counts
%% them. A frame counts once its packet has left the send batch.
-spec datagrams_sent(pid()) -> non_neg_integer().
datagrams_sent(Conn) ->
    {_StateName, #state{socket = Socket}} = sys:get_state(Conn),
    case Socket of
        {'$socket', _} ->
            #{counters := #{write_pkg := N}} = socket:info(Socket),
            N;
        Port ->
            {ok, [{send_cnt, N}]} = inet:getstat(Port, [send_cnt]),
            N
    end.

%% A connected state with one open stream, the send queue already holding
%% QueueBytes and the peer's windows set to StreamWindow / ConnWindow.
%% Pacing and coalescing are off, so a sealed packet reaches the socket
%% at once and the congestion window alone limits a burst.
-spec state_for_admission(
    non_neg_integer(), non_neg_integer(), non_neg_integer(), non_neg_integer()
) -> #state{}.
state_for_admission(StreamId, QueueBytes, StreamWindow, ConnWindow) ->
    S = state_with_send_stream(StreamId, 0, false),
    #{StreamId := Stream} = S#state.streams,
    S#state{
        streams = #{StreamId => Stream#stream_state{send_max_data = StreamWindow}},
        max_data_remote = ConnWindow,
        send_queue_bytes = QueueBytes,
        coalesce = false,
        cfg = (S#state.cfg)#conn_cfg{
            pacing_enabled = false
        }
    }.

%% The parts of the state a refused write must leave alone.
-spec send_snapshot(#state{}, non_neg_integer()) -> map().
send_snapshot(#state{pn_app = PN, streams = Streams} = S, StreamId) ->
    #{StreamId := #stream_state{send_offset = SendOffset}} = Streams,
    #{
        next_pn => PN#pn_space.next_pn,
        loss_state => S#state.loss_state,
        cc_state => S#state.cc_state,
        send_queue_bytes => S#state.send_queue_bytes,
        send_queue_count => S#state.send_queue_count,
        send_offset => SendOffset,
        data_sent => S#state.data_sent
    }.

%% Datagrams handed to the state's socket so far.
-spec datagrams_out(#state{}) -> non_neg_integer().
datagrams_out(#state{socket = Socket}) ->
    {ok, [{send_cnt, N}]} = inet:getstat(Socket, [send_cnt]),
    N.

-spec queue_head(#state{}) -> term().
queue_head(State) ->
    case quic_connection:next_to_send(State) of
        empty -> empty;
        Entry -> {value, Entry}
    end.

%% Queue Data at Offset and advance the stream's send offset past it, as
%% a congestion-blocked write leaves it.
-spec queue_stream(#state{}, non_neg_integer(), non_neg_integer(), binary()) -> #state{}.
queue_stream(State, StreamId, Offset, Data) ->
    S1 = quic_connection:queue_stream_data(StreamId, Offset, Data, false, State),
    #{StreamId := Stream} = S1#state.streams,
    S1#state{
        streams = (S1#state.streams)#{
            StreamId := Stream#stream_state{send_offset = Offset + byte_size(Data)}
        }
    }.

%% {StreamId, Offset, Size} of every queued entry: lost data, new data in
%% the order it is served, then the data of blocked streams by stream.
-spec queued_entries(#state{}) -> [{non_neg_integer(), non_neg_integer(), non_neg_integer()}].
queued_entries(#state{send_queue = PQ, send_waiting = Waiting} = State) ->
    Lost = lists:append([queue:to_list(Bucket) || Bucket <- tuple_to_list(PQ)]),
    [
        {StreamId, Offset, Size}
     || {_Kind, StreamId, Offset, _Data, _Fin, Size} <- Lost ++ quic_stream_queue:to_list(Waiting)
    ] ++ parked_entries(State).

%% {StreamId, Offset, Size} of what the blocked streams have waiting, by stream.
-spec parked_entries(#state{}) -> [{non_neg_integer(), non_neg_integer(), non_neg_integer()}].
parked_entries(#state{send_waiting = Waiting}) ->
    [
        {StreamId, Offset, Size}
     || {_Kind, StreamId, Offset, _Data, _Fin, Size} <- quic_stream_queue:blocked(Waiting)
    ].

%% Like state_for_admission/4 with one stream per {StreamId, Urgency,
%% StreamWindow} and an empty queue.
-spec state_with_send_windows(
    [{non_neg_integer(), 0..7, non_neg_integer()}], non_neg_integer()
) -> #state{}.
state_with_send_windows(Streams, ConnWindow) ->
    S = state_for_admission(0, 0, 0, ConnWindow),
    #{0 := Template} = S#state.streams,
    S#state{
        streams = maps:from_list([
            {Id, Template#stream_state{id = Id, urgency = Urgency, send_max_data = Window}}
         || {Id, Urgency, Window} <- Streams
        ])
    }.

%% A connected state whose receive limits differ by stream kind, to see
%% which one a new stream is given.
-spec state_with_stream_limits(client | server, non_neg_integer(), non_neg_integer()) ->
    #state{}.
state_with_stream_limits(Role, BidiLocal, BidiRemote) ->
    S = state_with_keys(Role),
    S#state{
        next_stream_id_bidi =
            case Role of
                client -> 0;
                server -> 1
            end,
        max_streams_bidi_local = 10,
        max_streams_bidi_remote = 10,
        max_data_local = 16777216,
        data_received = 0,
        recv_buffer_bytes = 0,
        streams = #{},
        transport_params = #{},
        owner = self(),
        cfg = (S#state.cfg)#conn_cfg{
            max_stream_data_bidi_local = BidiLocal,
            max_stream_data_bidi_remote = BidiRemote,
            %% Small enough that the test's one byte triggers no window update.
            fc_max_receive_window = 16384
        }
    }.

-spec recv_max_data(#state{}, non_neg_integer()) -> non_neg_integer().
recv_max_data(#state{streams = Streams}, StreamId) ->
    #{StreamId := #stream_state{recv_max_data = Max}} = Streams,
    Max.

-spec send_queue_full_refusals(#state{}) -> non_neg_integer().
send_queue_full_refusals(S) -> quic_connection:count(?C_SEND_QUEUE_FULL_REFUSALS, S).

%% A connected client that has opened stream 0 and can send frames: its
%% stream and connection limits start at Window, and grow to MaxWindow.
-spec state_for_manual_recv(pos_integer(), pos_integer()) -> #state{}.
state_for_manual_recv(Window, MaxWindow) ->
    S0 = state_with_stream_limits(client, Window, Window),
    S1 = state_sending(S0#state{
        pn_app = (S0#state.hs)#hs.pn_handshake,
        max_data_local = Window,
        coalesce = false,
        cfg = (S0#state.cfg)#conn_cfg{
            fc_max_receive_window = MaxWindow
        }
    }),
    {ok, 0, S2} = quic_connection:do_open_stream(S1),
    S2.

%% state_for_manual_recv/2 where the peer may open bidi and uni streams
%% with Window each, and reset them with RESET_STREAM_AT.
-spec state_for_peer_streams(pos_integer(), pos_integer()) -> #state{}.
state_for_peer_streams(Window, MaxWindow) ->
    S = state_for_manual_recv(Window, MaxWindow),
    S#state{
        max_streams_uni_local = 10,
        cfg = (S#state.cfg)#conn_cfg{max_stream_data_uni = Window, reset_stream_at_enabled = true}
    }.

%% State with an alpn_handler, as a listener configures it.
-spec with_alpn_handler(#state{}, fun()) -> #state{}.
with_alpn_handler(#state{cfg = Cfg} = S, Fn) ->
    S#state{cfg = Cfg#conn_cfg{alpn_handler = Fn}}.

%% The stream counts as manual for connection credit.
-spec manual_tracked(#state{}, non_neg_integer()) -> boolean().
manual_tracked(#state{manual_recv_streams = Manual}, StreamId) ->
    sets:is_element(StreamId, Manual).

%% A stream's receive fields.
-spec stream_recv(#state{}, non_neg_integer()) -> map().
stream_recv(#state{streams = Streams}, StreamId) ->
    #{StreamId := S} = Streams,
    #{
        flow => S#stream_state.recv_flow,
        offset => S#stream_state.recv_offset,
        max => S#stream_state.recv_max_data,
        consumed => S#stream_state.recv_consumed
    }.

-spec max_data_local(#state{}) -> non_neg_integer().
max_data_local(#state{max_data_local = M}) -> M.

%% A state owned by the caller, with QueueBytes queued and a send_ready
%% requested or not.
-spec state_wanting_send_ready(non_neg_integer(), boolean()) -> #state{}.
state_wanting_send_ready(QueueBytes, Wanted) ->
    #state{owner = self(), send_queue_bytes = QueueBytes, send_ready_wanted = Wanted}.

-spec send_ready_wanted(#state{}) -> boolean().
send_ready_wanted(#state{send_ready_wanted = W}) -> W.

%% A connected client that may send DATAGRAMs: the peer advertised
%% PeerMax as its max_datagram_frame_size, the path is PMTU.
-spec state_for_datagram(non_neg_integer(), #pmtu_state{} | undefined) -> #state{}.
state_for_datagram(PeerMax, PMTU) ->
    S = state_for_admission(0, 0, 1000000, 1000000),
    S#state{
        loss_state = quic_loss:on_handshake_confirmed(quic_loss:new()),
        owner = self(),
        transport_params = #{},
        max_datagram_frame_size_remote = PeerMax,
        pmtu_state = PMTU,
        last_activity = erlang:monotonic_time(millisecond)
    }.

%% Size and frames of each 1-RTT packet sent, in packet-number order.
-spec app_packets_sent(#state{}) -> [{non_neg_integer(), [term()]}].
app_packets_sent(#state{loss_state = L}) ->
    Sent = lists:sort(maps:to_list(quic_loss:sent_packets(app, L))),
    [{Size, Frames} || {_PN, #sent_packet{size = Size, frames = Frames}} <- Sent].

%% What quic:get_stats/1 answers for State.
-spec connection_stats(#state{}) -> map().
connection_stats(State) ->
    {keep_state, _, [{reply, _, {ok, Stats}}]} =
        quic_connection:connected({call, {self(), make_ref()}}, get_stats, State),
    Stats.

%% A connected client that advertised LocalMax as its
%% max_datagram_frame_size, owned by the caller.
-spec state_receiving_datagrams(non_neg_integer()) -> #state{}.
state_receiving_datagrams(LocalMax) ->
    S = state_for_datagram(65535, undefined),
    S#state{cfg = (S#state.cfg)#conn_cfg{max_datagram_frame_size_local = LocalMax}}.

%% The session ticket a client connection put in its ClientHello.
offered_ticket(Conn) ->
    {_StateName, #state{hs = #hs{tls_ch1_opts = Opts}}} = sys:get_state(Conn),
    maps:get(session_ticket, Opts, undefined).
