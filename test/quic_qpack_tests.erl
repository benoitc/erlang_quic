%%% -*- erlang -*-
%%%
%%% Unit tests for QPACK header compression (RFC 9204)
%%%
%%% Copyright (c) 2024-2026 Benoit Chesneau
%%% Apache License 2.0

-module(quic_qpack_tests).

-include_lib("eunit/include/eunit.hrl").

%%====================================================================
%% Stateless API Tests
%%====================================================================

encode_simple_headers_test() ->
    Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>}],
    Encoded = quic_qpack:encode(Headers),
    ?assert(is_binary(Encoded)),
    ?assert(byte_size(Encoded) > 0).

decode_simple_headers_test() ->
    Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

encode_decode_roundtrip_test() ->
    Headers = [
        {<<":method">>, <<"POST">>},
        {<<":scheme">>, <<"https">>},
        {<<":path">>, <<"/api/v1/resource">>},
        {<<":authority">>, <<"example.com">>},
        {<<"content-type">>, <<"application/json">>},
        {<<"accept">>, <<"*/*">>}
    ],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

encode_empty_headers_test() ->
    Headers = [],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual([], Decoded).

%%====================================================================
%% Static Table Tests
%%====================================================================

static_table_method_get_test() ->
    %% :method GET should use static table index 17
    Headers = [{<<":method">>, <<"GET">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

static_table_method_post_test() ->
    %% :method POST should use static table index 20
    Headers = [{<<":method">>, <<"POST">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

static_table_path_root_test() ->
    %% :path / should use static table index 1
    Headers = [{<<":path">>, <<"/">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

static_table_scheme_https_test() ->
    %% :scheme https should use static table index 23
    Headers = [{<<":scheme">>, <<"https">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

static_table_status_200_test() ->
    %% :status 200 should use static table index 25
    Headers = [{<<":status">>, <<"200">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

static_table_content_type_test() ->
    %% content-type with various values
    Headers = [{<<"content-type">>, <<"text/html; charset=utf-8">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

%%====================================================================
%% Byte-vector Tests (RFC 9204 wire format)
%%
%% The round-trip tests above pass even when the encoder emits a
%% malformed prefix, because the bundled decoder is lenient. These
%% assert the exact bytes a conformant peer (e.g. nghttp3) would see.
%%====================================================================

field_section_prefix_static_only_test() ->
    %% RFC 9204 Section 4.5.1: a static-only field section carries
    %% Required Insert Count 0 and Base 0, encoded as S=0, DeltaBase=0.
    %% The two-byte prefix is therefore `00 00`. A Base byte of 0x80
    %% (S=1) would mean Base = RIC - DeltaBase - 1 = -1 and is rejected
    %% as QPACK_DECOMPRESSION_FAILED.
    Encoded = quic_qpack:encode([{<<":status">>, <<"200">>}]),
    ?assertMatch(<<16#00, 16#00, _/binary>>, Encoded).

encode_status_200_bytes_test() ->
    %% Prefix `00 00` + `:status 200` as static index 25 (indexed field
    %% line `11011001` = 0xD9).
    Encoded = quic_qpack:encode([{<<":status">>, <<"200">>}]),
    ?assertEqual(<<16#00, 16#00, 16#D9>>, Encoded).

encode_response_headers_bytes_test() ->
    %% Prefix `00 00` + `:status 200` (0xD9) + `content-length 1`:
    %% literal with name reference to static index 4 (`01010100` = 0x54),
    %% value "1" as a one-byte literal string (`01` length, `31`).
    Encoded = quic_qpack:encode([
        {<<":status">>, <<"200">>},
        {<<"content-length">>, <<"1">>}
    ]),
    ?assertEqual(<<16#00, 16#00, 16#D9, 16#54, 16#01, 16#31>>, Encoded).

%%====================================================================
%% Field Section Prefix Base reconstruction (RFC 9204 Section 4.5.1.2)
%%
%%   if Sign == 0: Base = ReqInsertCount + DeltaBase
%%   else:         Base = ReqInsertCount - DeltaBase - 1
%%====================================================================

decode_base_sign_zero_test() ->
    %% S=0: Base = Required Insert Count + Delta Base.
    ?assertEqual(13, quic_qpack_prefix:decode_base(0, 10, 3)).

decode_base_sign_one_test() ->
    %% S=1: Base = Required Insert Count - Delta Base - 1.
    ?assertEqual(6, quic_qpack_prefix:decode_base(1, 10, 3)).

decode_base_static_only_test() ->
    %% Static-only prefix (00 00): RIC=0, S=0, DeltaBase=0 -> Base=0.
    ?assertEqual(0, quic_qpack_prefix:decode_base(0, 0, 0)).

decode_base_sign_one_boundary_test() ->
    %% S=1 with DeltaBase=0 -> Base = RIC - 1.
    ?assertEqual(4, quic_qpack_prefix:decode_base(1, 5, 0)).

%%====================================================================
%% Required Insert Count reconstruction (RFC 9204 Section 4.5.1.1)
%%
%%   EncInsertCount = 0 -> RIC = 0
%%   else MaxValue   = TotalInserts + MaxEntries
%%        MaxWrapped = floor(MaxValue / 2*MaxEntries) * 2*MaxEntries
%%        RIC        = MaxWrapped + EncInsertCount - 1  (wrap if > MaxValue)
%%====================================================================

decode_ric_zero_test() ->
    %% EncInsertCount 0 decodes to 0 regardless of table state.
    ?assertEqual(0, quic_qpack_prefix:decode_ric(0, 128, 1000)).

decode_ric_no_wrap_test() ->
    %% MaxEntries=128: RIC=1 encodes as (1 rem 256)+1 = 2.
    ?assertEqual(1, quic_qpack_prefix:decode_ric(2, 128, 1)).

decode_ric_no_wrap_large_test() ->
    %% RIC=100 encodes as (100 rem 256)+1 = 101.
    ?assertEqual(100, quic_qpack_prefix:decode_ric(101, 128, 100)).

decode_ric_wraparound_test() ->
    %% MaxEntries=2 (FullRange 4), TotalInserts=10: EncInsertCount 2 wraps
    %% back to RIC=9 ((9 rem 4)+1 = 2).
    ?assertEqual(9, quic_qpack_prefix:decode_ric(2, 2, 10)).

%% Invalid prefixes are QPACK_DECOMPRESSION_FAILED (RFC 9204 Sections
%% 4.5.1.1, 4.5.1.2 and 2.2.3). The decoder below advertised 128 bytes,
%% so MaxEntries is 4 and FullRange 8.
-define(BAD_PREFIX(Reason), {error, {qpack_decompression_failed, Reason}}).

encoded_insert_count_above_full_range_is_refused_test() ->
    D = quic_qpack:new(#{max_allowed_capacity => 128}),
    ?assertEqual(
        ?BAD_PREFIX(invalid_required_insert_count), element(1, quic_qpack:decode(<<9, 0>>, D))
    ),
    ?assertEqual(7, quic_qpack_prefix:decode_ric(8, 4, 7)).

wrapped_insert_count_below_full_range_is_refused_test() ->
    %% 0 inserts: MaxValue 4, so 6 decodes to 5, above it, and cannot
    %% have wrapped.
    D = quic_qpack:new(#{max_allowed_capacity => 128}),
    ?assertEqual(
        ?BAD_PREFIX(invalid_required_insert_count), element(1, quic_qpack:decode(<<6, 0>>, D))
    ),
    ?assertEqual({blocked, 4}, element(1, quic_qpack:decode(<<5, 0>>, D))).

encoded_insert_count_for_zero_is_refused_test() ->
    D = quic_qpack:new(#{max_allowed_capacity => 128}),
    ?assertEqual(
        ?BAD_PREFIX(invalid_required_insert_count), element(1, quic_qpack:decode(<<1, 0>>, D))
    ),
    ?assertEqual({ok, []}, element(1, quic_qpack:decode(<<0, 0>>, D))).

sign_bit_base_below_zero_is_refused_test() ->
    D = decoder_with([{<<"x-a">>, <<"1">>}]),
    %% Required Insert Count 1 is encoded as 2; Sign 1 with Delta Base 1
    %% puts the Base at -1, with Delta Base 0 at 0.
    ?assertEqual(?BAD_PREFIX(negative_base), element(1, quic_qpack:decode(<<2, 16#81>>, D))),
    ?assertEqual({ok, []}, element(1, quic_qpack:decode(<<2, 16#80>>, D))).

reference_at_or_above_required_insert_count_is_refused_test() ->
    A = {<<"x-a">>, <<"1">>},
    D = decoder_with([A, {<<"x-b">>, <<"2">>}]),
    %% Required Insert Count 1, Base 2: relative index 0 is entry 1, which
    %% the count does not cover; relative index 1 is entry 0.
    ?assertEqual(
        {error, {invalid_dynamic_index, 1}}, element(1, quic_qpack:decode(<<2, 1, 16#80>>, D))
    ),
    ?assertEqual({ok, [A]}, element(1, quic_qpack:decode(<<2, 1, 16#81>>, D))),
    %% the same through a post-Base index: Base 0, post-Base index 1
    ?assertEqual(
        {error, {invalid_dynamic_index, 1}},
        element(1, quic_qpack:decode(<<2, 16#80, 16#11>>, D))
    ),
    ?assertEqual({ok, [A]}, element(1, quic_qpack:decode(<<2, 16#80, 16#10>>, D))).

%% A decoder whose table holds Fields, inserted by the peer's encoder.
decoder_with(Fields) ->
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_, E1} = quic_qpack:encode(Fields, E0),
    D0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {ok, D1} = quic_qpack:process_encoder_instructions(quic_qpack:get_encoder_instructions(E1), D0),
    ?assertEqual(length(Fields), quic_qpack:get_insert_count(D1)),
    D1.

%%====================================================================
%% Literal Header Tests
%%====================================================================

encode_literal_header_test() ->
    %% Custom header not in static table
    Headers = [{<<"x-custom-header">>, <<"custom-value">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

encode_literal_header_empty_value_test() ->
    Headers = [{<<"x-empty">>, <<>>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

encode_literal_header_long_value_test() ->
    LongValue = binary:copy(<<"x">>, 1000),
    Headers = [{<<"x-long">>, LongValue}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

%%====================================================================
%% Stateful API Tests
%%====================================================================

new_state_test() ->
    State = quic_qpack:new(),
    ?assertEqual(0, quic_qpack:get_dynamic_capacity(State)),
    ?assertEqual(0, quic_qpack:get_insert_count(State)).

new_state_with_capacity_test() ->
    State = quic_qpack:new(#{max_dynamic_size => 4096}),
    ?assertEqual(4096, quic_qpack:get_dynamic_capacity(State)).

set_dynamic_capacity_under_max_test() ->
    State0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    State1 = quic_qpack:set_dynamic_capacity(2048, State0),
    ?assertEqual(2048, quic_qpack:get_dynamic_capacity(State1)).

%% RFC 9204 §4.3: the encoder's Set Dynamic Table Capacity instruction
%% MUST NOT advertise a capacity greater than the peer's maximum. The
%% API clamps so a caller can't produce a non-conformant instruction.
set_dynamic_capacity_clamps_to_max_test() ->
    State0 = quic_qpack:new(#{max_dynamic_size => 1024}),
    State1 = quic_qpack:set_dynamic_capacity(4096, State0),
    ?assertEqual(1024, quic_qpack:get_dynamic_capacity(State1)).

%% RFC 9114 §7.2.4.2: a 0-RTT client encoder must not use the dynamic
%% table before the server's SETTINGS are known. `max_allowed_capacity'
%% seeds the negotiation ceiling while leaving the table disabled, so
%% early-data requests stay static-only (no encoder-stream inserts a
%% default-capacity-0 server would reject).
new_with_allowed_capacity_starts_static_test() ->
    E0 = quic_qpack:new(#{max_allowed_capacity => 4096}),
    ?assertEqual(0, quic_qpack:get_dynamic_capacity(E0)),
    {Encoded, E1} = quic_qpack:encode([{<<"x-custom">>, <<"value">>}], 0, E0),
    ?assertEqual(<<>>, quic_qpack:get_encoder_instructions(E1)),
    %% Static-only field section prefix is 00 00 (RIC = 0, Base = 0).
    ?assertMatch(<<0, 0, _/binary>>, Encoded).

%% Once the peer's SETTINGS arrive, set_dynamic_capacity raises the table
%% up to the seeded ceiling and the encoder begins inserting entries.
allowed_capacity_enables_dynamic_after_negotiation_test() ->
    E0 = quic_qpack:new(#{max_allowed_capacity => 4096}),
    E1 = quic_qpack:set_dynamic_capacity(4096, E0),
    ?assertEqual(4096, quic_qpack:get_dynamic_capacity(E1)),
    {_Encoded, E2} = quic_qpack:encode([{<<"x-custom">>, <<"value">>}], 0, E1),
    ?assertNotEqual(<<>>, quic_qpack:get_encoder_instructions(E2)).

stateful_encode_decode_test() ->
    Encoder = quic_qpack:new(),
    Decoder = quic_qpack:new(),
    Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/test">>}],

    {Encoded, _Encoder1} = quic_qpack:encode(Headers, Encoder),
    {{ok, Decoded}, _Decoder1} = quic_qpack:decode(Encoded, Decoder),
    ?assertEqual(Headers, Decoded).

%%====================================================================
%% Dynamic Table Tests
%%====================================================================

dynamic_table_capacity_test() ->
    %% Test that dynamic table capacity can be set
    State = quic_qpack:new(#{max_dynamic_size => 4096}),
    ?assertEqual(4096, quic_qpack:get_dynamic_capacity(State)),
    ?assertEqual(0, quic_qpack:get_insert_count(State)).

%%====================================================================
%% Dynamic Table round-trip (encoder stream + field section)
%%
%% Full flow: encode (insert + literal) -> feed encoder instructions to
%% the decoder -> acknowledge -> re-encode (dynamic reference) -> decode.
%%====================================================================

%% Insert one entry, acknowledge it, then reference it (RIC = insert_count).
dynamic_reference_newest_roundtrip_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    D0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_Literal, E1} = quic_qpack:encode(H, 0, E0),
    {ok, D1} = quic_qpack:process_encoder_instructions(
        quic_qpack:get_encoder_instructions(E1), D0
    ),
    {ok, E2} = quic_qpack:process_decoder_instructions(
        quic_qpack:encode_insert_count_increment(1), quic_qpack:clear_encoder_instructions(E1)
    ),
    {Ref, _E3} = quic_qpack:encode(H, 4, E2),
    %% The re-encode is a dynamic Indexed Field Line (10xxxxxx) after the
    %% 2-byte prefix, not another literal.
    <<_Prefix:2/binary, Tag:2, _/bitstring>> = Ref,
    ?assertEqual(2#10, Tag),
    ?assertEqual({ok, H}, element(1, quic_qpack:decode(Ref, D1))).

%% Reference a NON-newest entry (RIC < insert_count). The field section must
%% signal Base = insert_count (DeltaBase = insert_count - RIC); signalling
%% Base = RIC made the decoder resolve the wrong absolute index.
dynamic_reference_older_entry_roundtrip_test() ->
    A = {<<"a">>, <<"1">>},
    B = {<<"b">>, <<"2">>},
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    D0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_, E1} = quic_qpack:encode([A], 0, E0),
    {ok, D1} = quic_qpack:process_encoder_instructions(
        quic_qpack:get_encoder_instructions(E1), D0
    ),
    {_, E2} = quic_qpack:encode([B], 4, quic_qpack:clear_encoder_instructions(E1)),
    {ok, D2} = quic_qpack:process_encoder_instructions(
        quic_qpack:get_encoder_instructions(E2), D1
    ),
    {ok, E3} = quic_qpack:process_decoder_instructions(
        quic_qpack:encode_insert_count_increment(2), quic_qpack:clear_encoder_instructions(E2)
    ),
    {Ref, _E4} = quic_qpack:encode([A], 8, E3),
    ?assertEqual({ok, [A]}, element(1, quic_qpack:decode(Ref, D2))).

%% A field section that arrives before its encoder-stream inserts decodes as
%% {blocked, RIC}; once the inserts are processed, the retry succeeds.
dynamic_blocked_stream_recovery_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    D0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_, E1} = quic_qpack:encode(H, 0, E0),
    Instr = quic_qpack:get_encoder_instructions(E1),
    {ok, E2} = quic_qpack:process_decoder_instructions(
        quic_qpack:encode_insert_count_increment(1), quic_qpack:clear_encoder_instructions(E1)
    ),
    {Ref, _E3} = quic_qpack:encode(H, 4, E2),
    ?assertMatch({blocked, 1}, element(1, quic_qpack:decode(Ref, D0))),
    {ok, D1} = quic_qpack:process_encoder_instructions(Instr, D0),
    ?assertEqual({ok, H}, element(1, quic_qpack:decode(Ref, D1))).

%% A Required Insert Count whose encoded value reaches 255 must use the
%% 8-bit prefix-integer continuation encoding (RFC 9204 Section 4.5.1.1);
%% packing it as a raw byte truncated the prefix and silently dropped the
%% section. Insert 254 entries, then reference entry 253 (RIC = 254 ->
%% encoded insert count 255).
dynamic_large_insert_count_roundtrip_test() ->
    Cap = 4096,
    E0 = quic_qpack:new(#{max_dynamic_size => Cap}),
    D0 = quic_qpack:new(#{max_dynamic_size => Cap}),
    {Ef, Df} = lists:foldl(
        fun(I, {E, D}) ->
            H = [{<<"h", (integer_to_binary(I))/binary>>, <<"v">>}],
            {_, E1} = quic_qpack:encode(H, I, E),
            {ok, D1} = quic_qpack:process_encoder_instructions(
                quic_qpack:get_encoder_instructions(E1), D
            ),
            %% Acknowledged at once, so the oldest entries can be evicted.
            {ok, E2} = quic_qpack:process_decoder_instructions(
                quic_qpack:encode_insert_count_increment(1),
                quic_qpack:clear_encoder_instructions(E1)
            ),
            {E2, D1}
        end,
        {E0, D0},
        lists:seq(0, 253)
    ),
    ?assertEqual(254, quic_qpack:get_insert_count(Ef)),
    H = [{<<"h253">>, <<"v">>}],
    {Ref, _E} = quic_qpack:encode(H, 999, Ef),
    ?assertEqual({ok, H}, element(1, quic_qpack:decode(Ref, Df))).

%%====================================================================
%% Huffman Encoding Tests
%%====================================================================

huffman_encode_test() ->
    Input = <<"www.example.com">>,
    Encoded = quic_qpack_huffman:encode(Input),
    ?assert(is_binary(Encoded)),
    %% Huffman encoding should be smaller
    ?assert(byte_size(Encoded) =< byte_size(Input)).

huffman_decode_test() ->
    Input = <<"www.example.com">>,
    Encoded = quic_qpack_huffman:encode(Input),
    Decoded = quic_qpack_huffman:decode(Encoded),
    ?assertEqual(Input, Decoded).

huffman_roundtrip_empty_test() ->
    Input = <<>>,
    Encoded = quic_qpack_huffman:encode(Input),
    Decoded = quic_qpack_huffman:decode(Encoded),
    ?assertEqual(Input, Decoded).

huffman_roundtrip_all_ascii_test() ->
    %% Test with various ASCII characters
    Input = <<"Hello, World! 123 @#$%">>,
    Encoded = quic_qpack_huffman:encode(Input),
    Decoded = quic_qpack_huffman:decode(Encoded),
    ?assertEqual(Input, Decoded).

huffman_encoded_size_test() ->
    Input = <<"www.example.com">>,
    Size = quic_qpack_huffman:encoded_size(Input),
    Encoded = quic_qpack_huffman:encode(Input),
    ?assertEqual(Size, byte_size(Encoded)).

huffman_decode_safe_test() ->
    Input = <<"test string">>,
    Encoded = quic_qpack_huffman:encode(Input),
    {ok, Decoded} = quic_qpack_huffman:decode_safe(Encoded),
    ?assertEqual(Input, Decoded).

%%====================================================================
%% Error Handling Tests
%%====================================================================

decode_invalid_prefix_test() ->
    %% Invalid required insert count prefix
    Invalid = <<16#FF, 16#FF>>,
    ?assertMatch({error, _}, quic_qpack:decode(Invalid)).

%%====================================================================
%% Encoder Instructions Tests
%%====================================================================

get_encoder_instructions_test() ->
    State = quic_qpack:new(),
    Instructions = quic_qpack:get_encoder_instructions(State),
    ?assertEqual(<<>>, Instructions).

clear_encoder_instructions_test() ->
    State0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    %% Encode something to potentially generate instructions
    {_Encoded, State1} = quic_qpack:encode(
        [{<<"x-custom">>, <<"value">>}],
        State0
    ),
    State2 = quic_qpack:clear_encoder_instructions(State1),
    ?assertEqual(<<>>, quic_qpack:get_encoder_instructions(State2)).

%%====================================================================
%% Section Acknowledgement Tests
%%====================================================================

encode_section_ack_test() ->
    StreamId = 4,
    Ack = quic_qpack:encode_section_ack(StreamId),
    ?assert(is_binary(Ack)),
    %% Section ack format: 1xxxxxxx (7-bit prefix)
    <<First, _/binary>> = Ack,
    ?assert((First band 16#80) =:= 16#80).

encode_insert_count_increment_test() ->
    Increment = 5,
    Inc = quic_qpack:encode_insert_count_increment(Increment),
    ?assert(is_binary(Inc)),
    %% Insert count increment format: 00xxxxxx (6-bit prefix)
    <<First, _/binary>> = Inc,
    ?assert((First band 16#C0) =:= 16#00).

%%====================================================================
%% Mixed Static/Literal Headers Test
%%====================================================================

mixed_headers_test() ->
    Headers = [
        % Static table
        {<<":method">>, <<"GET">>},
        % Static table
        {<<":scheme">>, <<"https">>},
        % Name in static, value literal
        {<<":authority">>, <<"api.example.com">>},
        % Name in static, value literal
        {<<":path">>, <<"/v1/users/123">>},
        % Fully literal
        {<<"x-request-id">>, <<"abc-123-def">>},
        % Name in static
        {<<"accept">>, <<"application/json">>}
    ],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

%%====================================================================
%% Binary Header Values Test
%%====================================================================

binary_values_test() ->
    %% Headers with binary values that need proper encoding
    Headers = [
        {<<"content-length">>, <<"12345">>},
        {<<"date">>, <<"Sat, 01 Jan 2025 00:00:00 GMT">>}
    ],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

%%====================================================================
%% Multiple Encodes Test
%%====================================================================

multiple_encodes_test() ->
    State = quic_qpack:new(),

    Headers1 = [{<<":method">>, <<"GET">>}],
    {Encoded1, State1} = quic_qpack:encode(Headers1, State),

    Headers2 = [{<<":method">>, <<"POST">>}],
    {Encoded2, _State2} = quic_qpack:encode(Headers2, State1),

    ?assert(is_binary(Encoded1)),
    ?assert(is_binary(Encoded2)),
    ?assertNotEqual(Encoded1, Encoded2).

%%====================================================================
%% Huffman string encoding / EOS validation (RFC 7541 §5.2)
%%====================================================================

%% Literal values that compress should round-trip through Huffman encoding.
huffman_encoded_roundtrip_test() ->
    Headers = [
        {<<"x-long-header">>, <<"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">>}
    ],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

%% Short values should remain non-Huffman (encoded_size >= raw).
huffman_skip_for_small_value_test() ->
    Headers = [{<<"x-s">>, <<"a">>}],
    Encoded = quic_qpack:encode(Headers),
    {ok, Decoded} = quic_qpack:decode(Encoded),
    ?assertEqual(Headers, Decoded).

%% RFC 9204 §4.4.3: Insert Count Increment with value 0 is a decoder-stream
%% error.
insert_count_increment_zero_rejected_test() ->
    %% Encoded form of an Insert Count Increment with value 0: prefix 00 + 0.
    Instruction = <<0:8>>,
    State = quic_qpack:new(),
    ?assertMatch({error, _}, quic_qpack:process_decoder_instructions(Instruction, State)).

%% RFC 9204 §4.4.3: an increment past the inserts the encoder made is a
%% decoder-stream error.
insert_count_increment_beyond_inserts_rejected_test() ->
    Increment = quic_qpack:encode_insert_count_increment(1),
    ?assertMatch(
        {error, {invalid_increment, 1, 0}},
        quic_qpack:process_decoder_instructions(Increment, quic_qpack:new())
    ),
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_, E1} = quic_qpack:encode([{<<"x-custom">>, <<"value">>}], E0),
    ?assertMatch({ok, _}, quic_qpack:process_decoder_instructions(Increment, E1)).

%% RFC 7541 §5.2: EOS symbol or over-long padding must be rejected on decode.
huffman_invalid_eos_rejected_test() ->
    %% Build a literal with huffman flag=1 but with an EOS-only encoded byte
    %% stream (all-ones), which contains EOS and must fail validation.
    Prefix = <<0:2, 0:6>>,
    %% Literal with literal name, huffman name = 0, name len = 1
    NameLenByte = <<0:1, 1:3, 1:4>>,
    Name = <<"x">>,
    %% Value: huffman flag=1, 4 bytes of 0xFF (will contain EOS symbol)
    ValueLenByte = <<1:1, 4:7>>,
    Value = <<16#FF, 16#FF, 16#FF, 16#FF>>,
    Header = <<NameLenByte/binary, Name/binary, ValueLenByte/binary, Value/binary>>,
    Block = <<Prefix/binary, Header/binary>>,
    ?assertMatch({error, _}, quic_qpack:decode(Block)).

%%====================================================================
%% QPACK Compliance Checks (RFC 9204)
%%====================================================================

%% RFC 9204 §4.3: a decoder that receives a Set Dynamic Table Capacity
%% instruction whose value exceeds its advertised maximum MUST treat
%% this as QPACK_ENCODER_STREAM_ERROR. `process_encoder_instructions'
%% propagates {set_capacity_exceeds_max, _, _} which the H3 connection
%% layer maps to the H3 error.
encoder_set_capacity_over_max_rejected_test() ->
    %% Build Set Dynamic Table Capacity with value 2048. Prefix 001,
    %% 5-bit value: 2048 does not fit, so first byte is 0b00111111 = 0x3F
    %% then the varint continuation for (2048 - 31) = 2017 = 0xE1 0x0F.
    Instruction = <<2#00111111, 16#E1, 16#0F>>,
    State = quic_qpack:new(#{max_dynamic_size => 1024}),
    ?assertMatch(
        {error, {set_capacity_exceeds_max, 2048, 1024}},
        quic_qpack:process_encoder_instructions(Instruction, State)
    ).

%%====================================================================
%% Encoder stream: what a peer can make us hold
%%====================================================================

%% An instruction announces a length before its bytes arrive, so a peer
%% that announces a huge one and stops pins that memory until the
%% connection ends. Nothing an insertable entry could need is refused:
%% the entry has to fit the capacity in force, so a literal name beyond
%% it cannot be one.
literal_name_beyond_the_capacity_is_refused_test() ->
    State = with_capacity(256),
    ?assertMatch(
        {error, _},
        quic_qpack:process_encoder_instructions(insert_literal_header(1024), State)
    ).

%% Huffman encoding can expand as well as shrink, up to 30 bits for one
%% byte, so a Huffman length merely above the capacity may still decode
%% to an entry that fits and has to be allowed to wait for its bytes.
huffman_name_a_little_over_the_capacity_still_waits_test() ->
    State = with_capacity(256),
    ?assertMatch(
        {incomplete, _, _},
        quic_qpack:process_encoder_instructions(huffman_literal_header(300), State)
    ).

huffman_name_far_beyond_the_capacity_is_refused_test() ->
    State = with_capacity(256),
    ?assertMatch(
        {error, _},
        quic_qpack:process_encoder_instructions(huffman_literal_header(4 * 256 + 1), State)
    ).

%% With no capacity negotiated there is no table, so no insert can fit.
insert_before_set_capacity_is_refused_test() ->
    State = quic_qpack:new(#{max_allowed_capacity => 4096}),
    ?assertMatch(
        {error, _},
        quic_qpack:process_encoder_instructions(insert_literal(<<"name">>, <<"value">>), State)
    ).

%% RFC 9204 §3.2.2: an entry larger than the capacity is an error, not
%% something to drop while our insert count drifts from the peer's.
entry_larger_than_the_capacity_is_refused_test() ->
    State = with_capacity(64),
    Insert = insert_literal(binary:copy(<<"n">>, 40), binary:copy(<<"v">>, 40)),
    ?assertMatch({error, _}, quic_qpack:process_encoder_instructions(Insert, State)).

%% A malformed Huffman literal is an error the caller can act on, not an
%% exception that takes the connection process down with it.
malformed_huffman_on_the_encoder_stream_is_an_error_test() ->
    State = with_capacity(4096),
    %% All ones is the EOS padding pattern, which RFC 7541 §5.2 rejects.
    Insert = <<2#01100100, 16#FF, 16#FF, 16#FF, 16#FF, 0>>,
    ?assertMatch({error, _}, quic_qpack:process_encoder_instructions(Insert, State)).

%% A field section is decoded against the advertised ceiling, so one that
%% arrives before the encoder has set a capacity still decodes.
field_section_before_set_capacity_decodes_test() ->
    State = quic_qpack:new(#{max_allowed_capacity => 4096}),
    Encoder = quic_qpack:new(#{max_dynamic_size => 4096}),
    {Encoded, _} = quic_qpack:encode([{<<":method">>, <<"GET">>}], Encoder),
    ?assertMatch({{ok, [{<<":method">>, <<"GET">>}]}, _}, quic_qpack:decode(Encoded, State)).

%% Under 32 bytes the formula allows no entries at all, so a field section
%% that claims a dynamic reference cannot be decoded against one.
required_insert_count_without_room_for_an_entry_is_refused_test() ->
    State = quic_qpack:new(#{max_allowed_capacity => 16}),
    %% Prefix only: encoded Required Insert Count 1, Base delta 0.
    ?assertMatch({{error, _}, _}, quic_qpack:decode(<<1, 0>>, State)),
    ?assertMatch({{ok, []}, _}, quic_qpack:decode(<<0, 0>>, State)).

%% A decoder whose peer has set a capacity still takes inserts.
insert_within_the_capacity_is_accepted_test() ->
    State = with_capacity(4096),
    ?assertMatch(
        {ok, _},
        quic_qpack:process_encoder_instructions(insert_literal(<<"name">>, <<"value">>), State)
    ).

%% A decoder state whose peer has set Capacity to what we advertised.
with_capacity(Capacity) ->
    State = quic_qpack:new(#{max_allowed_capacity => Capacity}),
    {ok, State1} = quic_qpack:process_encoder_instructions(set_capacity(Capacity), State),
    State1.

set_capacity(Capacity) when Capacity < 31 ->
    <<2#001:3, Capacity:5>>;
set_capacity(Capacity) ->
    <<2#00111111, (encode_varint_tail(Capacity - 31))/binary>>.

%% Insert With Literal Name: 01Hxxxxx, name length in a 5-bit prefix.
insert_literal_header(NameLen) ->
    literal_header(0, NameLen).

huffman_literal_header(NameLen) ->
    literal_header(1, NameLen).

literal_header(H, NameLen) when NameLen < 31 ->
    <<2#01:2, H:1, NameLen:5>>;
literal_header(H, NameLen) ->
    <<2#01:2, H:1, 2#11111:5, (encode_varint_tail(NameLen - 31))/binary>>.

insert_literal(Name, Value) ->
    Header = literal_header(0, byte_size(Name)),
    <<Header/binary, Name/binary, (byte_size(Value)):8, Value/binary>>.

encode_varint_tail(Value) when Value < 128 ->
    <<Value:8>>;
encode_varint_tail(Value) ->
    <<1:1, (Value band 127):7, (encode_varint_tail(Value bsr 7))/binary>>.

%% RFC 9204 §3.1: static-table references MUST use a valid index
%% (0..98 in the v1 table). A reference to 99+ is undefined; the
%% decoder throws and the error surfaces as a decode error.
invalid_static_index_rejected_test() ->
    %% Field section prefix is 2 bytes: Encoded RIC (8-bit prefix) + S-flag
    %% + DeltaBase (7-bit prefix). Both zero means RIC=0, Base=0 (no
    %% dynamic entries referenced).
    Prefix = <<0, 0>>,
    %% Indexed Field Line with name reference to the static table:
    %% first byte is 11xxxxxx (6-bit index prefix). For index 99:
    %%   prefix bits 11, low 6 bits = 63 (max) = 0xFF
    %%   continuation byte carrying 99 - 63 = 36
    FieldLine = <<16#FF, 36>>,
    Block = <<Prefix/binary, FieldLine/binary>>,
    ?assertMatch({error, {invalid_static_index, _}}, quic_qpack:decode(Block)).

%% RFC 7541 §5.2: an invalid Huffman-coded string in a short-length field
%% value must be rejected. 32 one-bits is not a valid encoding. This
%% exercises the short-length Huffman value path in decode_string, which
%% previously used the non-validating decoder.
short_huffman_invalid_rejected_test() ->
    %% prefix(0,0) + literal-name "x" + Huffman value (len 4) of 0xFFFFFFFF.
    Bad = <<0, 0, 16#21, "x", 16#84, 16#FF, 16#FF, 16#FF, 16#FF>>,
    ?assertMatch({error, _}, quic_qpack:decode(Bad)).

%% Field lines decode in linear time: reading a line's first byte used to
%% copy the rest of the block, so this took seconds.
many_literal_field_lines_decode_in_linear_time_test() ->
    Lines = binary:copy(<<16#51, 0>>, 64000),
    {Us, {ok, Headers}} = timer:tc(fun() -> quic_qpack:decode(<<0, 0, Lines/binary>>) end),
    ?assertEqual(64000, length(Headers)),
    ?assert(Us < 500000).

%% decode/3 enforces the field section size limit (name + value + 32 per
%% field) while decoding.
field_section_limit_test() ->
    Lines = binary:copy(<<16#C1>>, 100),
    Block = <<0, 0, Lines/binary>>,
    %% Each static ":path /" field counts 5 + 1 + 32 = 38 bytes.
    State = quic_qpack:new(),
    ?assertMatch({{ok, [_ | _]}, _}, quic_qpack:decode(Block, State, 3800)),
    ?assertEqual(
        {{error, field_section_too_large}, State}, quic_qpack:decode(Block, State, 3799)
    ).

%% Decoding stops at the field that crosses the limit: an invalid line
%% after it is never reached.
field_section_limit_stops_decoding_test() ->
    Lines = binary:copy(<<16#C1>>, 100),
    Block = <<0, 0, Lines/binary, 16#80>>,
    ?assertMatch(
        {{error, {invalid_dynamic_index, _}}, _}, quic_qpack:decode(Block, quic_qpack:new())
    ),
    ?assertMatch(
        {{error, field_section_too_large}, _}, quic_qpack:decode(Block, quic_qpack:new(), 1000)
    ).

%% A static entry listed without a value decodes with an empty one.
indexed_static_entry_without_value_test() ->
    ?assertEqual({ok, [{<<"cookie">>, <<>>}]}, quic_qpack:decode(<<0, 0, 16#C5>>)),
    ?assertEqual({ok, [{<<":authority">>, <<>>}]}, quic_qpack:decode(<<0, 0, 16#C0>>)).

%% RFC 9204 Appendix A: static entry 2 is "age: 0".
static_entry_two_is_age_test() ->
    ?assertEqual({ok, [{<<"age">>, <<"0">>}]}, quic_qpack:decode(<<0, 0, 16#C2>>)),
    ?assertEqual(<<0, 0, 16#C2>>, quic_qpack:encode([{<<"age">>, <<"0">>}])).

%%====================================================================
%% Outstanding field sections (RFC 9204 §4.4.1)
%%====================================================================

%% A section with Required Insert Count 0 is never acknowledged, so
%% encoding one with a stream ID leaves nothing behind for that stream.
static_section_is_not_tracked_test() ->
    H = [{<<":status">>, <<"200">>}],
    E = quic_qpack:new(#{max_dynamic_size => 4096}),
    ?assertEqual(quic_qpack:encode(H, E), quic_qpack:encode(H, 4, E)).

%% One that references the dynamic table is, until it is acknowledged.
dynamic_section_is_tracked_until_acked_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    E = encoder_with_acked_entry(H),
    {Ref, Untracked} = quic_qpack:encode(H, E),
    {Ref, Tracked} = quic_qpack:encode(H, 4, E),
    ?assertEqual(1, quic_qpack:get_last_ric(Tracked)),
    ?assertNotEqual(Untracked, Tracked),
    ?assertEqual(
        {ok, Untracked},
        quic_qpack:process_decoder_instructions(quic_qpack:encode_section_ack(4), Tracked)
    ).

%% The acknowledgment is for the dynamic section even when a static one
%% went out on the stream before it.
section_ack_skips_static_sections_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    E0 = encoder_with_acked_entry(H),
    {_, E1} = quic_qpack:encode([{<<":status">>, <<"103">>}], 4, E0),
    {_, Untracked} = quic_qpack:encode(H, E1),
    {_, Tracked} = quic_qpack:encode(H, 4, E1),
    ?assertEqual(
        {ok, Untracked},
        quic_qpack:process_decoder_instructions(quic_qpack:encode_section_ack(4), Tracked)
    ).

%% RFC 9204 §4.4.1: an acknowledgment with no section outstanding on the
%% stream is a decoder stream error.
section_ack_with_nothing_outstanding_is_refused_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    {_, E1} = quic_qpack:encode(H, 4, encoder_with_acked_entry(H)),
    Ack = quic_qpack:encode_section_ack(4),
    {ok, E2} = quic_qpack:process_decoder_instructions(Ack, E1),
    ?assertEqual(
        {error, {unexpected_section_ack, 4}}, quic_qpack:process_decoder_instructions(Ack, E2)
    ),
    ?assertEqual(
        {error, {unexpected_section_ack, 8}},
        quic_qpack:process_decoder_instructions(quic_qpack:encode_section_ack(8), E1)
    ).

%% A stream that is over is forgotten without an acknowledgment.
release_stream_forgets_outstanding_sections_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    E = encoder_with_acked_entry(H),
    {_, Untracked} = quic_qpack:encode(H, E),
    {_, Tracked} = quic_qpack:encode(H, 4, E),
    ?assertEqual(Tracked, quic_qpack:release_stream(8, Tracked)),
    ?assertEqual(Untracked, quic_qpack:release_stream(4, Tracked)).

%% Once 100 streams wait for acknowledgments, a section for another
%% stream refers to no dynamic entry, so a peer that never acknowledges
%% cannot grow what the encoder keeps. A stream already waiting, or one
%% after an acknowledgment frees a slot, refers to the table again.
unacknowledged_streams_are_bounded_test() ->
    H = [{<<"x-custom">>, <<"value">>}],
    E0 = encoder_with_acked_entry(H),
    E1 = lists:foldl(
        fun(N, E) ->
            {_, E2} = quic_qpack:encode(H, 4 * N, E),
            ?assertEqual(1, quic_qpack:get_last_ric(E2)),
            E2
        end,
        E0,
        lists:seq(0, 99)
    ),
    {Static, E3} = quic_qpack:encode(H, 400, E1),
    ?assertEqual(0, quic_qpack:get_last_ric(E3)),
    ?assertMatch(<<0, _/binary>>, Static),
    ?assertEqual({ok, H}, quic_qpack:decode(Static)),
    ?assertEqual(E3, quic_qpack:release_stream(400, E3)),
    {_, E4} = quic_qpack:encode(H, 0, E1),
    ?assertEqual(1, quic_qpack:get_last_ric(E4)),
    {ok, E5} = quic_qpack:process_decoder_instructions(quic_qpack:encode_section_ack(8), E1),
    {_, E6} = quic_qpack:encode(H, 400, E5),
    ?assertEqual(1, quic_qpack:get_last_ric(E6)).

%%====================================================================
%% Evictable entries (RFC 9204 §2.1.1)
%%====================================================================

%% Room for one entry: a second needs the first evicted.
-define(ONE_ENTRY, 64).

%% An entry an unacknowledged section refers to is not evicted: the new
%% field goes as a literal and the peer can still decode that section.
an_entry_referenced_by_a_pending_section_is_not_evicted_test() ->
    A = {<<"x-a">>, <<"1">>},
    B = {<<"x-b">>, <<"2">>},
    {E1, D1} = acked_pair([A]),
    {Ref, E2} = quic_qpack:encode([A], 4, E1),
    ?assertEqual(1, quic_qpack:get_last_ric(E2)),
    {_, E3} = quic_qpack:encode([B], 8, E2),
    ?assertEqual(<<>>, quic_qpack:get_encoder_instructions(E3)),
    {ok, D2} = quic_qpack:process_encoder_instructions(quic_qpack:get_encoder_instructions(E3), D1),
    ?assertEqual({ok, [A]}, element(1, quic_qpack:decode(Ref, D2))),
    %% Once the section is acknowledged the entry can go.
    {ok, E4} = quic_qpack:process_decoder_instructions(quic_qpack:encode_section_ack(4), E3),
    {_, E5} = quic_qpack:encode([B], 12, E4),
    ?assertNotEqual(<<>>, quic_qpack:get_encoder_instructions(E5)).

%% Nor one the section being encoded refers to.
an_entry_the_section_refers_to_is_not_evicted_test() ->
    A = {<<"x-a">>, <<"1">>},
    B = {<<"x-b">>, <<"2">>},
    {E1, D1} = acked_pair([A]),
    {Ref, E2} = quic_qpack:encode([A, B], 4, E1),
    {ok, D2} = quic_qpack:process_encoder_instructions(quic_qpack:get_encoder_instructions(E2), D1),
    ?assertEqual({ok, [A, B]}, element(1, quic_qpack:decode(Ref, D2))).

%% Nor one whose insertion the decoder has not acknowledged.
an_unacknowledged_entry_is_not_evicted_test() ->
    E0 = quic_qpack:new(#{max_dynamic_size => ?ONE_ENTRY}),
    {_, E1} = quic_qpack:encode([{<<"x-a">>, <<"1">>}], 0, E0),
    E2 = quic_qpack:clear_encoder_instructions(E1),
    {_, E3} = quic_qpack:encode([{<<"x-b">>, <<"2">>}], 4, E2),
    ?assertEqual(<<>>, quic_qpack:get_encoder_instructions(E3)),
    ?assertEqual(1, quic_qpack:get_insert_count(E3)).

%% An encoder with room for one entry holding Fields, acknowledged, and the
%% decoder that received them.
acked_pair(Fields) ->
    E0 = quic_qpack:new(#{max_dynamic_size => ?ONE_ENTRY}),
    D0 = quic_qpack:new(#{max_dynamic_size => ?ONE_ENTRY}),
    {_, E1} = quic_qpack:encode(Fields, 0, E0),
    {ok, D1} = quic_qpack:process_encoder_instructions(quic_qpack:get_encoder_instructions(E1), D0),
    {ok, E2} = quic_qpack:process_decoder_instructions(
        quic_qpack:encode_insert_count_increment(length(Fields)),
        quic_qpack:clear_encoder_instructions(E1)
    ),
    {E2, D1}.

%% An encoder whose dynamic table holds H, acknowledged by the decoder.
encoder_with_acked_entry(H) ->
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_Literal, E1} = quic_qpack:encode(H, E0),
    {ok, E2} = quic_qpack:process_decoder_instructions(
        quic_qpack:encode_insert_count_increment(1), quic_qpack:clear_encoder_instructions(E1)
    ),
    E2.

%%====================================================================
%% Instructions that cannot be interpreted (RFC 9204 §6)
%%====================================================================

%% RFC 7541 §5.1: an integer longer than the implementation takes is a
%% decoding error. On the decoder stream it is returned, not thrown.
decoder_instruction_with_overlong_integer_test() ->
    Overlong = <<16#3F, (binary:copy(<<16#80>>, 9))/binary, 1>>,
    ?assertEqual(
        {error, prefixed_int_too_long},
        quic_qpack:process_decoder_instructions(Overlong, quic_qpack:new())
    ),
    %% the same instruction with a value that fits
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    {_, E1} = quic_qpack:encode([{<<"x-custom">>, <<"value">>}], E0),
    ?assertMatch({ok, _}, quic_qpack:process_decoder_instructions(<<1>>, E1)).

%% RFC 9204 §3.1: the static table has entries 0 to 98.
encoder_instruction_with_invalid_static_index_test() ->
    D = quic_qpack:new(#{max_dynamic_size => 4096}),
    %% Insert With Name Reference, static, index 99 then 98, value "v"
    ?assertEqual(
        {error, {invalid_static_index, 99}},
        quic_qpack:process_encoder_instructions(<<16#FF, 36, 1, $v>>, D)
    ),
    {ok, D1} = quic_qpack:process_encoder_instructions(<<16#FF, 35, 1, $v>>, D),
    ?assertEqual(1, quic_qpack:get_insert_count(D1)).

%%====================================================================
%% Required Insert Count against the decoder's maximum (RFC 9204 §4.5.1.1)
%%====================================================================

%% The encoder is willing to use more table than the decoder allows.
%% MaxEntries is the decoder's, floor(100 / 32) = 3, so the encoded count
%% wraps at 6: past that an encoder counting with its own 4096 sends a
%% value the decoder cannot map back.
ric_is_encoded_against_the_decoders_maximum_test() ->
    ric_roundtrip(4096, 100).

%% And the other way round: the decoder allows more than the encoder uses.
ric_is_encoded_against_a_larger_decoder_maximum_test() ->
    ric_roundtrip(64, 4096).

ric_roundtrip(EncoderCeiling, DecoderMax) ->
    E0 = quic_qpack:set_peer_max_capacity(
        DecoderMax, quic_qpack:new(#{max_allowed_capacity => EncoderCeiling})
    ),
    ?assertEqual(min(EncoderCeiling, DecoderMax), quic_qpack:get_dynamic_capacity(E0)),
    D0 = quic_qpack:new(#{max_allowed_capacity => DecoderMax}),
    lists:foldl(
        fun(N, {E, D}) ->
            H = [{<<"x-", (integer_to_binary(N))/binary>>, <<"v">>}],
            %% insert, let the decoder acknowledge, then refer to the entry
            {_Literal, E1} = quic_qpack:encode(H, E),
            {ok, D1} = quic_qpack:process_encoder_instructions(
                quic_qpack:get_encoder_instructions(E1), D
            ),
            {ok, E2} = quic_qpack:process_decoder_instructions(
                quic_qpack:encode_insert_count_increment(1),
                quic_qpack:clear_encoder_instructions(E1)
            ),
            {Ref, E3} = quic_qpack:encode(H, E2),
            ?assertEqual(N, quic_qpack:get_last_ric(E3)),
            ?assertEqual({N, {ok, H}}, {N, element(1, quic_qpack:decode(Ref, D1))}),
            {E3, D1}
        end,
        {E0, D0},
        lists:seq(1, 300)
    ).

%%====================================================================
%% Never-indexed literals (RFC 9204 Sections 4.5.4, 4.5.6 and 7.1.3)
%%====================================================================

%% A marked field is a literal with the N bit: a static name reference
%% when the name is in the static table, a literal name otherwise.
never_indexed_is_encoded_as_a_literal_with_n_test_() ->
    [
        ?_assertMatch(
            <<0, 0, 2#0111:4, _:4, _/binary>>, quic_qpack:encode([{Name, <<"v">>, never_indexed}])
        )
     || Name <- [<<"authorization">>, <<"cookie">>, <<":method">>]
    ] ++
        [
            ?_assertMatch(
                <<0, 0, 2#0011:4, 0:1, _:3, _/binary>>,
                quic_qpack:encode([{Name, <<"v">>, never_indexed}])
            )
         || Name <- [<<"x-key">>, <<"x-a-longer-secret-name">>]
        ].

%% Not even when the static table holds the exact field.
never_indexed_exact_static_match_stays_a_literal_test() ->
    ?assertMatch(
        <<0, 0, 2#0111:4, _:4, _/binary>>,
        quic_qpack:encode([{<<":method">>, <<"GET">>, never_indexed}])
    ),
    ?assertMatch(<<0, 0, 2#11:2, _:6>>, quic_qpack:encode([{<<":method">>, <<"GET">>}])).

%% It is not inserted, and an entry that already holds it is not used.
never_indexed_stays_out_of_the_dynamic_table_test() ->
    E0 = quic_qpack:new(#{max_dynamic_size => 4096}),
    Secret = {<<"x-token">>, <<"a-value-long-enough-to-index">>},
    {_, E1} = quic_qpack:encode([erlang:append_element(Secret, never_indexed)], 0, E0),
    ?assertEqual(0, quic_qpack:get_insert_count(E1)),
    ?assertEqual(<<>>, quic_qpack:get_encoder_instructions(E1)),
    %% the same field unmarked is inserted and, once acknowledged, indexed
    {_, E2} = quic_qpack:encode([Secret], 4, E1),
    ?assertEqual(1, quic_qpack:get_insert_count(E2)),
    {ok, E3} = quic_qpack:process_decoder_instructions(
        quic_qpack:encode_insert_count_increment(1), quic_qpack:clear_encoder_instructions(E2)
    ),
    {Indexed, E4} = quic_qpack:encode([Secret], 8, E3),
    ?assertEqual(1, quic_qpack:get_last_ric(E4)),
    ?assertMatch(<<_RIC, _Base, 2#10:2, _:6>>, Indexed),
    {Marked, E5} = quic_qpack:encode([erlang:append_element(Secret, never_indexed)], 12, E4),
    ?assertEqual(0, quic_qpack:get_last_ric(E5)),
    ?assertMatch(<<0, _Base, 2#0011:4, _/bitstring>>, Marked).

%% The decoder gives the mark to a caller that asked for it, and drops
%% it otherwise.
never_indexed_decode_is_opt_in_test() ->
    Fields = [
        {<<":method">>, <<"POST">>},
        {<<"authorization">>, <<"secret">>, never_indexed},
        {<<"x-key">>, <<"k">>, never_indexed},
        {<<"x-plain">>, <<"p">>}
    ],
    Encoded = quic_qpack:encode(Fields),
    ?assertEqual(
        {ok, Fields},
        element(1, quic_qpack:decode(Encoded, quic_qpack:new(#{never_indexed => true})))
    ),
    ?assertEqual(
        {ok, [
            {<<":method">>, <<"POST">>},
            {<<"authorization">>, <<"secret">>},
            {<<"x-key">>, <<"k">>},
            {<<"x-plain">>, <<"p">>}
        ]},
        quic_qpack:decode(Encoded)
    ).

%% The N bit of a literal whose name is a dynamic table reference, before
%% and after the Base (Sections 4.5.4 and 4.5.5).
never_indexed_with_a_dynamic_name_reference_test() ->
    D0 = quic_qpack:new(#{max_dynamic_size => 4096, never_indexed => true}),
    %% Insert With Literal Name: x-a = v
    {ok, D1} = quic_qpack:process_encoder_instructions(<<2#010:3, 3:5, "x-a", 1, $v>>, D0),
    Marked = [{<<"x-a">>, <<"w">>, never_indexed}],
    %% RIC 1, Base 1, 0110 + relative index 0
    ?assertMatch({{ok, Marked}, _}, quic_qpack:decode(<<2, 0, 2#01100000, 1, $w>>, D1)),
    %% RIC 1, Base 0 (Sign 1, Delta Base 0), 00001 + post-base index 0
    ?assertMatch({{ok, Marked}, _}, quic_qpack:decode(<<2, 16#80, 2#00001000, 1, $w>>, D1)),
    %% the same two with N clear
    Plain = [{<<"x-a">>, <<"w">>}],
    ?assertMatch({{ok, Plain}, _}, quic_qpack:decode(<<2, 0, 2#01000000, 1, $w>>, D1)),
    ?assertMatch({{ok, Plain}, _}, quic_qpack:decode(<<2, 16#80, 2#00000000, 1, $w>>, D1)).

%% A marked field counts against the field section size like any other.
never_indexed_counts_against_the_size_limit_test() ->
    Encoded = quic_qpack:encode([{<<"x-key">>, <<"0123456789">>, never_indexed}]),
    D = quic_qpack:new(#{never_indexed => true}),
    ?assertMatch({{ok, [_]}, _}, quic_qpack:decode(Encoded, D, 5 + 10 + 32)),
    ?assertMatch(
        {{error, field_section_too_large}, _}, quic_qpack:decode(Encoded, D, 5 + 10 + 31)
    ).

%% More than an instruction takes would leave it waiting for good, and less
%% than what is there would have it parsed again for nothing.
encoder_instruction_size_test() ->
    Long = binary:copy(<<"v">>, 200),
    Instructions = [
        %% name reference, one and more index bytes
        <<2#11:2, 5:6, 3, "abc">>,
        <<2#10:2, 63:6, 200, 1, 127, 73, Long/binary>>,
        %% literal name, one and more length bytes
        <<2#010:3, 3:5, "abc", 0>>,
        <<2#010:3, 31:5, 169, 1, Long/binary, 127, 73, Long/binary>>,
        <<2#010:3, 0:5, 2, "ab">>,
        <<2#000:3, 31:5, 5>>,
        <<2#001:3, 31:5, 225, 31>>
    ],
    [
        begin
            Size = quic_qpack:encoder_instruction_size(binary:part(I, 0, Have)),
            ?assert(Size =:= 0 orelse (Size > Have andalso Size =< byte_size(I)))
        end
     || I <- Instructions, Have <- lists:seq(1, byte_size(I) - 1)
    ],
    ?assertEqual(203 + 3, quic_qpack:encoder_instruction_size(<<2#10:2, 63:6, 0, 127, 75>>)).
