%%% -*- erlang -*-
%%%
%%% Tests for QUIC Session Tickets
%%% RFC 9001 Section 4.6
%%%

-module(quic_ticket_tests).

-include_lib("eunit/include/eunit.hrl").
-include("quic.hrl").

%%====================================================================
%% Ticket Store Tests
%%====================================================================

ticket_store_empty_test() ->
    Store = quic_ticket:new_store(),
    ?assertEqual(error, quic_ticket:lookup_ticket(<<"example.com">>, Store)).

ticket_store_roundtrip_test() ->
    Store = quic_ticket:new_store(),

    %% Create a session ticket
    Ticket = create_test_ticket(<<"example.com">>),

    %% Store it
    Store1 = quic_ticket:store_ticket(<<"example.com">>, Ticket, Store),

    %% Look it up
    {ok, Retrieved} = quic_ticket:lookup_ticket(<<"example.com">>, Store1),
    ?assertEqual(<<"example.com">>, Retrieved#session_ticket.server_name).

%% A ticket stands in for the authentication of the connection that
%% got it, so one from an unverified connection, or from one checked
%% against other trust anchors, is not offered where the server is to
%% be verified.
ticket_from_an_unverified_connection_test() ->
    Ticket = (create_test_ticket(<<"example.com">>))#session_ticket{verified_by = unverified},
    ?assertEqual(undefined, usable(Ticket, #{})),
    ?assertEqual(undefined, usable(Ticket, #{cacerts => [<<"ca">>]})),
    ?assertEqual(Ticket, usable(Ticket, #{verify => false})).

ticket_from_a_verified_connection_test() ->
    System = (create_test_ticket(<<"example.com">>))#session_ticket{verified_by = system},
    ?assertEqual(System, usable(System, #{})),
    ?assertEqual(undefined, usable(System, #{cacerts => [<<"ca">>]})),
    Private = System#session_ticket{
        verified_by = quic_connection:ticket_trust(#{cacerts => [<<"ca">>]})
    },
    ?assertEqual(Private, usable(Private, #{cacerts => [<<"ca">>]})),
    ?assertEqual(undefined, usable(Private, #{cacerts => [<<"other">>]})),
    ?assertEqual(undefined, usable(Private, #{})).

%% A ticket stored before it recorded how the server was verified.
ticket_without_a_verification_record_test() ->
    Old = erlang:delete_element(
        record_info(size, session_ticket), create_test_ticket(<<"example.com">>)
    ),
    Upgraded = quic_connection:upgrade_ticket(Old),
    ?assertEqual(undefined, Upgraded#session_ticket.verified_by),
    ?assertEqual(undefined, usable(Upgraded, #{})),
    ?assertEqual(Upgraded, usable(Upgraded, #{verify => false})).

%% 0-RTT data would go out under the ticket's cipher, so a ticket whose
%% cipher the connection no longer allows resumes without early data.
ticket_with_a_cipher_no_longer_allowed_test() ->
    Ticket = (create_test_ticket(<<"example.com">>))#session_ticket{verified_by = unverified},
    ?assertEqual(aes_128_gcm, Ticket#session_ticket.cipher),
    Opts = #{verify => false},
    ?assertEqual(Ticket, usable(Ticket, Opts)),
    ?assertEqual(Ticket, usable(Ticket, Opts#{ciphers => [aes_256_gcm, aes_128_gcm]})),
    ?assertEqual(
        Ticket#session_ticket{max_early_data = 0},
        usable(Ticket, Opts#{ciphers => [aes_256_gcm, chacha20_poly1305]})
    ).

usable(Ticket, Opts) ->
    quic_connection:ticket_for_ciphers(
        quic_connection:ticket_for_trust(Ticket, quic_connection:ticket_trust(Opts)),
        maps:get(ciphers, Opts, quic_connection:default_cipher_preference())
    ).

%% RFC 9846 Section 4.7.1: a client uses a ticket for 7 days at most,
%% whatever lifetime the server gave it.
ticket_used_for_seven_days_at_most_test_() ->
    Day = 86400,
    [
        ?_assertEqual(Expected, lookup_aged(Age, Lifetime))
     || {Age, Lifetime, Expected} <- [
            {6 * Day, 16#FFFFFFFF, true},
            {7 * Day, 16#FFFFFFFF, true},
            {7 * Day + 1, 16#FFFFFFFF, false},
            {8 * Day, 16#FFFFFFFF, false},
            {2 * Day, Day, false}
        ]
    ].

%% Whether a ticket received Age seconds ago with Lifetime is still
%% used, by lookup and by the expiry sweep.
lookup_aged(Age, Lifetime) ->
    T = create_test_ticket(<<"example.com">>),
    Aged = T#session_ticket{lifetime = Lifetime, received_at = erlang:system_time(second) - Age},
    Store = quic_ticket:store_ticket(<<"example.com">>, Aged, quic_ticket:new_store()),
    Found = (quic_ticket:lookup_ticket(<<"example.com">>, Store) =/= error),
    ?assertEqual(Found, map_size(quic_ticket:clear_expired(Store)) =:= 1),
    Found.

%% A server takes a ticket it issued for the lifetime it advertised in
%% NewSessionTicket and no longer, on lookup and on single use.
issued_ticket_ends_with_its_lifetime_test() ->
    #session_ticket{ticket = Id, lifetime = Lifetime} =
        Ticket = quic_ticket:create_ticket(<<"example.com">>, <<0:256>>, 0, aes_128_gcm, <<"h3">>),
    Tab = ets:new(issued, [set, public]),
    Stored = fun(AgeSeconds) ->
        ets:insert(Tab, {Id, Ticket, erlang:monotonic_time(millisecond) - AgeSeconds * 1000})
    end,
    try
        Stored(Lifetime - 60),
        ?assertEqual({ok, Ticket}, quic_ticket:lookup_issued(Tab, Id)),
        ?assertEqual({ok, Ticket}, quic_ticket:take_issued(Tab, Id)),
        Stored(Lifetime + 60),
        ?assertEqual(error, quic_ticket:lookup_issued(Tab, Id)),
        Stored(Lifetime + 60),
        ?assertEqual(error, quic_ticket:take_issued(Tab, Id)),
        ?assertEqual([], ets:tab2list(Tab))
    after
        ets:delete(Tab)
    end.

%% An entry left by a version with another record is dropped.
issued_ticket_of_another_version_test() ->
    Tab = ets:new(issued, [set, public]),
    try
        Old = erlang:delete_element(record_info(size, session_ticket), issued_ticket()),
        ets:insert(Tab, {<<"id">>, Old, erlang:monotonic_time(millisecond)}),
        ?assertEqual(error, quic_ticket:lookup_issued(Tab, <<"id">>)),
        ?assertEqual([], ets:tab2list(Tab))
    after
        ets:delete(Tab)
    end.

%% Tickets an application kept from earlier versions: without transport
%% parameters, and without what says how long they are good for.
ticket_of_an_earlier_version_is_upgraded_test() ->
    Ticket = create_test_ticket(<<"example.com">>),
    Fields = tuple_to_list(Ticket),
    [
        ?assertEqual(
            Ticket, quic_connection:upgrade_ticket(list_to_tuple(lists:sublist(Fields, Size)))
        )
     || Size <- lists:seq(#session_ticket.transport_params - 1, length(Fields))
    ],
    ?assertEqual(
        Ticket#session_ticket.received_at + 7 * 86400, quic_ticket:authenticated_until(Ticket)
    ).

%% Must match quic_ticket.
-define(MAX_TICKETS, 10000).

%% A full table makes room by dropping its oldest tickets.
full_table_evicts_oldest_test() ->
    with_filled_table(?MAX_TICKETS, fun(Tab) ->
        Ticket = issued_ticket(),
        true = quic_ticket:store_issued(Tab, Ticket),
        ?assert(ets:info(Tab, size) =< ?MAX_TICKETS),
        ?assertEqual([], ets:lookup(Tab, filler_id(?MAX_TICKETS))),
        ?assertMatch([_], ets:lookup(Tab, filler_id(1))),
        ?assertMatch({ok, _}, quic_ticket:lookup_issued(Tab, Ticket#session_ticket.ticket))
    end).

%% A table already past the limit, filled by concurrent stores, shrinks.
overfull_table_shrinks_test() ->
    with_filled_table(?MAX_TICKETS + 5, fun(Tab) ->
        true = quic_ticket:store_issued(Tab, issued_ticket()),
        ?assert(ets:info(Tab, size) =< ?MAX_TICKETS)
    end).

%% N tickets stored 1..N seconds ago, filler N the oldest.
with_filled_table(N, Fun) ->
    Tab = ets:new(issued, [set, public]),
    Now = erlang:monotonic_time(millisecond),
    Ticket = issued_ticket(),
    true = ets:insert(Tab, [{filler_id(I), Ticket, Now - I * 1000} || I <- lists:seq(1, N)]),
    try
        Fun(Tab)
    after
        ets:delete(Tab)
    end.

filler_id(I) -> <<"filler", I:32>>.

issued_ticket() ->
    quic_ticket:create_ticket(<<"example.com">>, <<0:256>>, 0, aes_128_gcm, <<"h3">>).

ticket_store_clear_test() ->
    Store = quic_ticket:new_store(),
    Ticket = create_test_ticket(<<"example.com">>),
    Store1 = quic_ticket:store_ticket(<<"example.com">>, Ticket, Store),

    %% Clear the ticket
    Store2 = quic_ticket:clear_ticket(<<"example.com">>, Store1),

    %% Should no longer be found
    ?assertEqual(error, quic_ticket:lookup_ticket(<<"example.com">>, Store2)).

ticket_store_multiple_test() ->
    Store = quic_ticket:new_store(),
    Ticket1 = create_test_ticket(<<"example.com">>),
    Ticket2 = create_test_ticket(<<"other.com">>),

    Store1 = quic_ticket:store_ticket(<<"example.com">>, Ticket1, Store),
    Store2 = quic_ticket:store_ticket(<<"other.com">>, Ticket2, Store1),

    {ok, R1} = quic_ticket:lookup_ticket(<<"example.com">>, Store2),
    {ok, R2} = quic_ticket:lookup_ticket(<<"other.com">>, Store2),

    ?assertEqual(<<"example.com">>, R1#session_ticket.server_name),
    ?assertEqual(<<"other.com">>, R2#session_ticket.server_name).

%%====================================================================
%% PSK Derivation Tests
%%====================================================================

psk_derivation_test() ->
    %% Test that PSK derivation produces correct-length output
    ResumptionSecret = crypto:strong_rand_bytes(32),
    Ticket = create_test_ticket(<<"example.com">>),
    Ticket1 = Ticket#session_ticket{resumption_secret = ResumptionSecret},

    PSK = quic_ticket:derive_psk(ResumptionSecret, Ticket1),
    ?assertEqual(32, byte_size(PSK)).

psk_derivation_deterministic_test() ->
    ResumptionSecret = crypto:strong_rand_bytes(32),
    Nonce = crypto:strong_rand_bytes(8),
    Ticket = #session_ticket{
        server_name = <<"example.com">>,
        nonce = Nonce,
        cipher = aes_128_gcm,
        resumption_secret = ResumptionSecret,
        lifetime = 86400,
        received_at = erlang:system_time(second),
        max_early_data = 0,
        age_add = 0,
        ticket = <<>>
    },

    PSK1 = quic_ticket:derive_psk(ResumptionSecret, Ticket),
    PSK2 = quic_ticket:derive_psk(ResumptionSecret, Ticket),
    ?assertEqual(PSK1, PSK2).

psk_derivation_aes_256_test() ->
    %% AES-256-GCM uses SHA-384, so PSK should be 48 bytes
    ResumptionSecret = crypto:strong_rand_bytes(48),
    Ticket = create_test_ticket(<<"example.com">>),
    Ticket1 = Ticket#session_ticket{cipher = aes_256_gcm},

    PSK = quic_ticket:derive_psk(ResumptionSecret, Ticket1),
    ?assertEqual(48, byte_size(PSK)).

%%====================================================================
%% NewSessionTicket Parsing Tests
%%====================================================================

parse_new_session_ticket_basic_test() ->
    %% Build a simple NewSessionTicket message
    Lifetime = 86400,
    AgeAdd = 12345,
    Nonce = <<1, 2, 3, 4, 5, 6, 7, 8>>,
    Ticket = <<"session_ticket_data">>,
    TicketLen = byte_size(Ticket),
    NonceLen = byte_size(Nonce),

    %% No extensions
    Message = <<Lifetime:32, AgeAdd:32, NonceLen, Nonce/binary, TicketLen:16, Ticket/binary, 0:16>>,

    {ok, Parsed} = quic_ticket:parse_new_session_ticket(Message),
    ?assertEqual(Lifetime, maps:get(lifetime, Parsed)),
    ?assertEqual(AgeAdd, maps:get(age_add, Parsed)),
    ?assertEqual(Nonce, maps:get(nonce, Parsed)),
    ?assertEqual(Ticket, maps:get(ticket, Parsed)),
    ?assertEqual(0, maps:get(max_early_data, Parsed)).

parse_new_session_ticket_with_early_data_test() ->
    Lifetime = 3600,
    AgeAdd = 99999,
    Nonce = <<1, 2, 3, 4>>,
    Ticket = <<"ticket">>,
    MaxEarlyData = 16384,

    %% early_data extension (type 0x002a)
    EarlyDataExt = <<16#00, 16#2a, 4:16, MaxEarlyData:32>>,
    ExtLen = byte_size(EarlyDataExt),

    Message =
        <<Lifetime:32, AgeAdd:32, (byte_size(Nonce)), Nonce/binary, (byte_size(Ticket)):16,
            Ticket/binary, ExtLen:16, EarlyDataExt/binary>>,

    {ok, Parsed} = quic_ticket:parse_new_session_ticket(Message),
    ?assertEqual(MaxEarlyData, maps:get(max_early_data, Parsed)).

parse_new_session_ticket_invalid_test() ->
    %% Too short
    ?assertEqual({error, decode_error}, quic_ticket:parse_new_session_ticket(<<1, 2, 3>>)).

%% RFC 9846 Section 4.7.1: a NewSessionTicket that does not decode is a
%% decode_error, wherever it is cut short or overruns.
parse_new_session_ticket_malformed_test_() ->
    Head = <<3600:32, 0:32, 4, "nonc">>,
    Ticket = <<6:16, "ticket">>,
    Malformed = [
        {no_extensions_field, <<Head/binary, Ticket/binary>>},
        {half_extensions_field, <<Head/binary, Ticket/binary, 0>>},
        {short_extensions, <<Head/binary, Ticket/binary, 8:16, 0, 16#2a, 0, 4>>},
        {trailing_bytes, <<Head/binary, Ticket/binary, 0:16, 0>>},
        {empty_ticket, <<Head/binary, 0:16, 0:16>>},
        {short_early_data, <<Head/binary, Ticket/binary, 6:16, 0, 16#2a, 2:16, 0:16>>},
        {long_early_data, <<Head/binary, Ticket/binary, 9:16, 0, 16#2a, 5:16, 0:40>>}
    ],
    [
        {
            atom_to_list(Name),
            ?_assertEqual({error, decode_error}, quic_ticket:parse_new_session_ticket(Msg))
        }
     || {Name, Msg} <- Malformed
    ].

%%====================================================================
%% NewSessionTicket Building Tests
%%====================================================================

build_new_session_ticket_no_early_data_test() ->
    Ticket = #session_ticket{
        server_name = <<"example.com">>,
        ticket = <<"ticket_data">>,
        lifetime = 3600,
        age_add = 12345,
        nonce = <<1, 2, 3, 4>>,
        resumption_secret = crypto:strong_rand_bytes(32),
        max_early_data = 0,
        received_at = erlang:system_time(second),
        cipher = aes_128_gcm
    },
    Message = quic_ticket:build_new_session_ticket(Ticket),
    {ok, Parsed} = quic_ticket:parse_new_session_ticket(Message),
    ?assertEqual(0, maps:get(max_early_data, Parsed)).

%% RFC 9001 Section 4.6.1: QUIC requires max_early_data_size to be 0xffffffff
%% on the wire. Strict clients like quiche/curl reject other values.
build_new_session_ticket_rfc9001_max_early_data_test() ->
    Ticket = #session_ticket{
        server_name = <<"example.com">>,
        ticket = <<"ticket_data">>,
        lifetime = 3600,
        age_add = 12345,
        nonce = <<1, 2, 3, 4>>,
        resumption_secret = crypto:strong_rand_bytes(32),
        max_early_data = 16384,
        received_at = erlang:system_time(second),
        cipher = aes_128_gcm
    },
    Message = quic_ticket:build_new_session_ticket(Ticket),
    {ok, Parsed} = quic_ticket:parse_new_session_ticket(Message),
    %% Regardless of input max_early_data, wire value must be 0xFFFFFFFF
    ?assertEqual(16#FFFFFFFF, maps:get(max_early_data, Parsed)).

build_new_session_ticket_roundtrip_test() ->
    Ticket = create_test_ticket(<<"example.com">>),
    Message = quic_ticket:build_new_session_ticket(Ticket),
    {ok, Parsed} = quic_ticket:parse_new_session_ticket(Message),
    ?assertEqual(Ticket#session_ticket.lifetime, maps:get(lifetime, Parsed)),
    ?assertEqual(Ticket#session_ticket.age_add, maps:get(age_add, Parsed)),
    ?assertEqual(Ticket#session_ticket.nonce, maps:get(nonce, Parsed)),
    ?assertEqual(Ticket#session_ticket.ticket, maps:get(ticket, Parsed)).

%%====================================================================
%% Resumption Secret Tests
%%====================================================================

resumption_secret_derivation_test() ->
    MasterSecret = crypto:strong_rand_bytes(32),
    TranscriptHash = crypto:strong_rand_bytes(32),

    ResSecret = quic_ticket:derive_resumption_secret(
        aes_128_gcm, MasterSecret, TranscriptHash, <<>>
    ),

    ?assertEqual(32, byte_size(ResSecret)).

%%====================================================================
%% Helper Functions
%%====================================================================

create_test_ticket(ServerName) ->
    #session_ticket{
        server_name = ServerName,
        ticket = crypto:strong_rand_bytes(32),
        lifetime = 86400,
        age_add = rand:uniform(16#FFFFFFFF),
        nonce = crypto:strong_rand_bytes(8),
        resumption_secret = crypto:strong_rand_bytes(32),
        max_early_data = 16384,
        received_at = erlang:system_time(second),
        cipher = aes_128_gcm,
        alpn = <<"h3">>
    }.
