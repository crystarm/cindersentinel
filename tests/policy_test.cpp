#include "aegis_c_api.h"
#include "policy/cbor.h"
#include "policy/hash.h"
#include "policy/keys.h"
#include "policy/scheme.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
using bytes = std::vector<uint8_t>;

// {1: "cindersentinel.policy", 2: 1, 4: []}, with shortest encodings and sorted keys.
const bytes minimal_policy = {
    0xa3, 0x01, 0x75,
    'c', 'i', 'n', 'd', 'e', 'r', 's', 'e', 'n', 't', 'i', 'n', 'e', 'l',
    '.', 'p', 'o', 'l', 'i', 'c', 'y',
    0x02, 0x01, 0x04, 0x80,
};

void require(bool condition, const std::string &message)
{
    if (!condition) throw std::runtime_error(message);
}

cs::cbor_value minimal_value()
{
    return cs::cbor_value::make_map(
        {cs::CSK_KIND, cs::CSK_V, cs::CSK_RULES},
        {cs::cbor_value::make_text("cindersentinel.policy"),
         cs::cbor_value::make_uint(1), cs::cbor_value::make_array({})});
}

bytes encode(const cs::cbor_value &value)
{
    bytes out;
    cs::cbor_error err;
    if (!cs::cbor_encode_canonical(value, out, err))
        throw std::runtime_error("canonical encode failed: " + err.msg);
    return out;
}

void expect_api_rejection(const uint8_t *data, size_t size, const std::string &name)
{
    char err[256] = {};
    const int rc = aegis_validate(data, size, err, sizeof(err));
    require(rc != 0, name + ": API accepted invalid input");
    require(err[0] != '\0', name + ": API rejection lacked a diagnostic");
}

void expect_policy_rejection(const bytes &input, const std::string &name)
{
    bytes canonical;
    cs::policy_summary summary;
    cs::policy_error err;
    const bool ok = cs::policy_parse_validate_canonical(input, canonical, summary, err);
    require(!ok, name + ": schema accepted invalid input");
    require(!err.msg.empty(), name + ": schema rejection lacked a diagnostic");
    expect_api_rejection(input.data(), input.size(), name);
}

void expect_decode_rejection(const bytes &input, const std::string &name,
                             cs::cbor_decode_limits limits = {})
{
    cs::cbor_value decoded;
    cs::cbor_error err;
    size_t used = 0;
    const uint8_t empty = 0;
    const bool ok = cs::cbor_decode_strict(input.empty() ? &empty : input.data(),
                                         input.size(), decoded, used, limits, err);
    require(!ok, name + ": decoder accepted invalid input");
    require(!err.msg.empty(), name + ": decoder rejection lacked a diagnostic");
}

void test_minimal_policy()
{
    require(encode(minimal_value()) == minimal_policy, "minimal policy wire encoding changed");

    cs::cbor_value decoded;
    cs::cbor_error decode_error;
    size_t used = 0;
    const bool decoded_ok = cs::cbor_decode_strict(
        minimal_policy.data(), minimal_policy.size(), decoded, used, {}, decode_error);
    require(decoded_ok, "minimal CBOR decode failed: " + decode_error.msg);
    require(used == minimal_policy.size(), "decoder did not consume the entire policy");
    require(decoded.t == cs::cbor_type::MAP, "decoded policy is not a map");
    require(decoded.map_keys == std::vector<uint64_t>{cs::CSK_KIND, cs::CSK_V, cs::CSK_RULES},
            "decoded policy keys changed");
    require(encode(decoded) == minimal_policy, "CBOR canonical roundtrip changed bytes");

    bytes canonical;
    cs::policy_summary summary;
    cs::policy_error err;
    const bool ok = cs::policy_parse_validate_canonical(minimal_policy, canonical, summary, err);
    require(ok, "minimal policy rejected: " + err.msg);
    require(canonical == minimal_policy, "schema canonicalization changed canonical bytes");
    require(summary.kind == "cindersentinel.policy" && summary.v == 1,
            "incorrect policy kind/version summary");
    require(summary.rule_count == 0 && summary.tcp_forbid.empty() && summary.udp_forbid.empty(),
            "empty policy acquired rules or port ranges");
    require(!summary.icmp_forbid && summary.ipv4_frag_drop && !summary.ipv4_encap_drop,
            "minimal policy defaults changed");

    bytes roundtrip;
    cs::policy_summary roundtrip_summary;
    const bool roundtrip_ok = cs::policy_parse_validate_canonical(
        canonical, roundtrip, roundtrip_summary, err);
    require(roundtrip_ok, "canonical policy failed revalidation: " + err.msg);
    require(roundtrip == canonical, "schema canonicalization is not idempotent");
    require(cs::sha256_hex(canonical) ==
                "be92193135e00a91cb230424e184b98cca378d1cfd0a6e43a9de9cd0cd0dd210",
            "minimal policy SHA-256 differs from known digest");

    char api_error[256] = "stale diagnostic";
    const int rc = aegis_validate(canonical.data(), canonical.size(), api_error, sizeof(api_error));
    require(rc == 0, std::string("API rejected canonical policy: ") + api_error);
    require(api_error[0] == '\0', "API did not clear the success diagnostic");
    require(aegis_validate(canonical.data(), canonical.size(), nullptr, 0) == 0,
            "API requires an error buffer on success");
}

void test_noncanonical_policy()
{
    bytes unsorted = minimal_policy;
    std::rotate(unsorted.begin() + 1, unsorted.end() - 4, unsorted.end());
    bytes overlong = minimal_policy;
    // Encode the version value as 0x18 0x01 instead of 0x01.
    overlong.insert(overlong.end() - 3, 0x18);

    for (const auto &input : {unsorted, overlong})
    {
        cs::cbor_value decoded;
        cs::cbor_error decode_error;
        size_t used = 0;
        const bool decoded_ok = cs::cbor_decode_strict(
            input.data(), input.size(), decoded, used, {}, decode_error);
        require(decoded_ok, "noncanonical CBOR failed decoding: " + decode_error.msg);
        require(used == input.size(), "noncanonical CBOR was not fully consumed");
        require(encode(decoded) == minimal_policy, "CBOR encoding did not normalize the policy");

        bytes canonical;
        cs::policy_summary summary;
        cs::policy_error err;
        const bool ok = cs::policy_parse_validate_canonical(input, canonical, summary, err);
        require(ok, "schema rejected normalizable policy: " + err.msg);
        require(canonical == minimal_policy, "schema did not normalize the policy");
        expect_api_rejection(input.data(), input.size(), "noncanonical policy");
    }
}

void test_invalid_inputs()
{
    struct invalid_case
    {
        const char *name;
        bytes input;
    };
    const invalid_case malformed[] = {
        {"truncated integer", {0x18}},
        {"truncated text", {0x61}},
        {"truncated array", {0x81}},
        {"truncated map", {0xa1, 0x01}},
        {"duplicate map key", {0xa2, 0x01, 0x00, 0x01, 0x01}},
        {"non-integer map key", {0xa1, 0x61, 'x', 0x00}},
        {"indefinite array", {0x9f, 0xff}},
        {"CBOR tag", {0xc0, 0x00}},
        {"floating-point value", {0xf9, 0x00, 0x00}},
        {"reserved additional info", {0x1c}},
    };
    expect_decode_rejection({}, "empty CBOR");
    for (const auto &test : malformed)
    {
        expect_decode_rejection(test.input, test.name);
        expect_policy_rejection(test.input, test.name);
    }

    expect_policy_rejection({0x80}, "non-map policy root");
    expect_policy_rejection({0xa0}, "missing required fields");
    bytes trailing = minimal_policy;
    trailing.push_back(0x00);
    expect_policy_rejection(trailing, "trailing data");

    auto root = minimal_value();
    root.map_vals[0] = cs::cbor_value::make_text("wrong.policy");
    expect_policy_rejection(encode(root), "wrong kind");
    root = minimal_value();
    root.map_vals[1] = cs::cbor_value::make_uint(2);
    expect_policy_rejection(encode(root), "unsupported version");
    root = minimal_value();
    root.map_vals[2] = cs::cbor_value::make_uint(0);
    expect_policy_rejection(encode(root), "non-array rules");
    root = minimal_value();
    root.map_keys.push_back(99);
    root.map_vals.push_back(cs::cbor_value::make_uint(0));
    expect_policy_rejection(encode(root), "unknown root field");

    cs::cbor_decode_limits limits;
    limits.max_bytes = minimal_policy.size() - 1;
    expect_decode_rejection(minimal_policy, "byte limit", limits);
    limits = {};
    limits.max_items = 1;
    expect_decode_rejection(minimal_policy, "item limit", limits);
    limits = {};
    limits.max_depth = 0;
    expect_decode_rejection(minimal_policy, "depth limit", limits);
}

void test_api_arguments()
{
    expect_api_rejection(nullptr, 0, "empty policy");
    expect_api_rejection(nullptr, 1, "null data with nonzero length");
    require(aegis_validate(nullptr, 0, nullptr, 0) != 0,
            "API requires an error buffer on failure");

    char tiny_error[2] = {'x', 'y'};
    const int tiny_rc = aegis_validate(nullptr, 0, tiny_error, 1);
    require(tiny_rc != 0 && tiny_error[0] == '\0' && tiny_error[1] == 'y',
            "API did not respect the one-byte error buffer");
    char untouched = 'x';
    const int zero_rc = aegis_validate(nullptr, 0, &untouched, 0);
    require(zero_rc != 0 && untouched == 'x', "API wrote into a zero-length error buffer");
}
} // namespace

int main()
{
    try
    {
        test_minimal_policy();
        test_noncanonical_policy();
        test_invalid_inputs();
        test_api_arguments();
        std::cout << "policy_test: all checks passed\n";
        return 0;
    }
    catch (const std::exception &err)
    {
        std::cerr << "policy_test: " << err.what() << '\n';
        return 1;
    }
}
