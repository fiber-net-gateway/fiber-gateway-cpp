#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <fiber/script/JsGc.h>
#include <fiber/script/ScriptCompiler.h>
#include <fiber/script/gc/GcInternal.h>
#include <fiber/script/std/StdLibrary.h>
#include "ScriptTestHelpers.h"
#include "script/std/RegexCache.h"

using fiber::script::AbiResult;
using fiber::script::GcHeap;
using fiber::script::GcString;
using fiber::script::JsNodeType;
using fiber::script::JsValue;
using fiber::script::ScriptAbortReason;
using fiber::script::ScriptResult;
using fiber::script::std_lib::StdLibrary;
using fiber::test::run_script;

namespace {

const GcString *as_string(const JsValue &value) { return js_value_heap_ptr<const GcString>(value); }

std::string string_to_utf8(const JsValue &value) {
    std::string out;
    if (fiber::script::js_value_is_borrowed_string(value)) {
        fiber::script::NativeStr native = fiber::script::js_value_native_string(value);
        out.assign(native.data, native.len);
        return out;
    }
    const auto *str = as_string(value);
    if (str) {
        std::string_view view;
        EXPECT_TRUE(fiber::script::gc_string_utf8_view(str, view));
        out.assign(view);
    }
    return out;
}

void expect_script_bool(std::string_view source, bool expected) {
    GcHeap heap;
    auto result = run_script(source, heap);
    ASSERT_TRUE(result.is_success()) << "script did not succeed";
    ASSERT_EQ(js_value_type(result.value()), JsNodeType::Boolean);
    EXPECT_EQ(fiber::script::js_value_bool(result.value()), expected);
}

void expect_script_int(std::string_view source, std::int64_t expected) {
    GcHeap heap;
    auto result = run_script(source, heap);
    ASSERT_TRUE(result.is_success()) << "script did not succeed";
    ASSERT_EQ(js_value_type(result.value()), JsNodeType::Integer);
    EXPECT_EQ(fiber::script::js_value_int64(result.value()), expected);
}

void expect_script_string(std::string_view source, std::string_view expected) {
    GcHeap heap;
    auto result = run_script(source, heap);
    ASSERT_TRUE(result.is_success()) << "script did not succeed";
    ASSERT_EQ(js_value_type(result.value()), JsNodeType::String);
    EXPECT_EQ(string_to_utf8(result.value()), expected);
}

void expect_script_null(std::string_view source) {
    GcHeap heap;
    auto result = run_script(source, heap);
    ASSERT_TRUE(result.is_success()) << "script did not succeed";
    EXPECT_EQ(js_value_type(result.value()), JsNodeType::Null);
}

// U+1D11E (MUSICAL SYMBOL G CLEF): a 4-byte UTF-8 sequence (F0 9D 84 9E) that
// occupies two UTF-16 code units, used to exercise the UTF-16 index model.
const std::string kSupp = "\xF0\x9D\x84\x9E"; // "𝄞"
const std::string kSuppText = std::string("a") + kSupp + "b"; // "a𝄞b" (u16 len 4)

std::string quote(const std::string &s) { return "\"" + s + "\""; }

} // namespace

// ---- Java StdTest oracles (non-regex) ----

TEST(StringsFuncsTest, HasPrefix) {
    expect_script_bool(R"(return strings.hasPrefix("abcdedf", "abc") === true;)", true);
    expect_script_bool(R"(return strings.hasPrefix("abcdedf", "xyz") === false;)", true);
}

TEST(StringsFuncsTest, HasSuffix) {
    expect_script_bool(R"(return strings.hasSuffix("abcdedf", "edf") === true;)", true);
    expect_script_bool(R"(return strings.hasSuffix("abcdedf", "abc") === false;)", true);
}

TEST(StringsFuncsTest, ToLower) {
    expect_script_bool(R"(return strings.toLower("abc123Abc") === "abc123abc";)", true);
    expect_script_string(R"(return strings.toLower("ABC");)", "abc");
}

TEST(StringsFuncsTest, ToUpper) {
    expect_script_bool(R"(return strings.toUpper("abc123Abc") === "ABC123ABC";)", true);
    expect_script_string(R"(return strings.toUpper("abc");)", "ABC");
}

TEST(StringsFuncsTest, ToLowerToUpperPreserveUtf16Units) {
    // Case flipping is ASCII-only (é/ö pass through verbatim); substring
    // indexes by UTF-16 units, so a corrupted utf16_len on the flipped result
    // (non-ASCII literal input takes the utf8_scan path) would mis-slice or
    // throw.
    expect_script_string(R"(return strings.substring(strings.toUpper("héllo"), 1, 2);)", "é");
    expect_script_string(R"(return strings.substring(strings.toLower("HÉLLO"), 1, 2);)", "É");
    // Runtime-concatenated heap string exercises the header-metadata path.
    expect_script_string(R"(let s = "ö" + "aB"; return strings.toUpper(s);)", "öAB");
    expect_script_string(R"(let s = "Ö" + "Ab"; return strings.toLower(s);)", "Öab");
}

TEST(StringsFuncsTest, Trim) {
    expect_script_bool(R"(return strings.trim(" \tabc \t ") === "abc";)", true);
    expect_script_bool(R"(return strings.trim("aaabc a", "a") === "bc ";)", true);
}

TEST(StringsFuncsTest, TrimLeft) {
    expect_script_bool(R"(return strings.trimLeft(" bc a ") === "bc a ";)", true);
    expect_script_bool(R"(return strings.trimLeft("aa bc a", "a") === " bc a";)", true);
}

TEST(StringsFuncsTest, TrimRight) {
    expect_script_bool(R"(return strings.trimRight(" bc a ") === " bc a";)", true);
    expect_script_bool(R"(return strings.trimRight(" bc a aa", "a") === " bc a ";)", true);
}

TEST(StringsFuncsTest, Split) {
    expect_script_bool(R"(let arr = strings.split("abcecdf", "c"); )"
                       R"(return length(arr) === 3 && arr[0] === "ab" && arr[1] === "e" && arr[2] === "df";)",
                       true);
}

TEST(StringsFuncsTest, Match) {
    expect_script_bool(R"js(return strings.match("aaabbbbccc", "a+b+c+");)js", true);
    // A partial match is enough; anchors ask for the whole string.
    expect_script_bool(R"js(return strings.match("xxabcxx", "abc");)js", true);
    expect_script_bool(R"js(return strings.match("xxabcxx", "^abc$");)js", false);
    expect_script_bool(R"js(return strings.match("abc", "^abc$");)js", true);
    expect_script_bool(R"js(return strings.match("ABC", "(?i)abc");)js", true);
    expect_script_bool(R"js(return strings.match("", "");)js", true);
}

TEST(StringsFuncsTest, MatchSoftFailures) {
    expect_script_null(R"js(return strings.match(1, "a");)js");
    expect_script_null(R"js(return strings.match("a", 1);)js");
    expect_script_null(R"js(return strings.match("a", "(");)js");
    expect_script_null(R"js(return strings.match("aa", "(a)\\1");)js"); // no backreferences
    expect_script_null(R"js(return strings.match("a", "(?=a)");)js");
}

TEST(StringsFuncsTest, MatchIsUnicodeAware) {
    expect_script_bool(R"js(return strings.match("é", "^.$");)js", true);
    expect_script_bool(R"js(return strings.match("😀", "^.$");)js", true);
}

TEST(StringsFuncsTest, FindAll) {
    expect_script_bool(R"js(let a = strings.findAll("aa b aaa", "a+");
                            return length(a) === 2 && a[0] === "aa" && a[1] === "aaa";)js",
                       true);
    expect_script_bool(R"js(let a = strings.findAll("id=1, id=22", "[0-9]+");
                            return length(a) === 2 && a[0] === "1" && a[1] === "22";)js",
                       true);
    expect_script_bool(R"js(return length(strings.findAll("abc", "x")) === 0;)js", true);
}

TEST(StringsFuncsTest, FindAllEmptyMatches) {
    // As in Go: an empty match right after a match does not count.
    expect_script_bool(R"js(let a = strings.findAll("baaab", "a*");
                            return length(a) === 3 && a[0] === "" && a[1] === "aaa" && a[2] === "";)js",
                       true);
    expect_script_bool(R"js(return length(strings.findAll("ab", "x*")) === 3;)js", true);
    expect_script_bool(R"js(return length(strings.findAll("", "x*")) === 1;)js", true);
    // Stepping over an empty match moves by a code point, not a byte.
    expect_script_bool(R"js(return length(strings.findAll("éé", "")) === 3;)js", true);
}

TEST(StringsFuncsTest, FindAllSoftFailures) {
    expect_script_null(R"js(return strings.findAll(1, "a");)js");
    expect_script_null(R"js(return strings.findAll("a", 1);)js");
    expect_script_null(R"js(return strings.findAll("a", "(");)js");
}

TEST(StringsFuncsTest, RegexCacheEvictsOldPatterns) {
    using fiber::script::std_lib::cached_regex;
    const fiber::regex::Regex *first = cached_regex("cache-first");
    ASSERT_NE(first, nullptr);
    EXPECT_EQ(cached_regex("cache-first"), first); // a hit returns the same entry

    // Invalid patterns are cached as well.
    EXPECT_EQ(cached_regex("cache-(invalid"), nullptr);
    EXPECT_EQ(cached_regex("cache-(invalid"), nullptr);

    for (int i = 0; i < 300; ++i) {
        ASSERT_NE(cached_regex("cache-" + std::to_string(i)), nullptr);
    }
    const fiber::regex::Regex *again = cached_regex("cache-first");
    ASSERT_NE(again, nullptr);
    EXPECT_EQ(again->test("cache-first", fiber::script::std_lib::regex_scratch()), fiber::regex::MatchStatus::Match);
}

TEST(StringsFuncsTest, Contains) {
    expect_script_bool(R"(return strings.contains("abcd-effe-ssf-fd", "e-ssf") === true;)", true);
    expect_script_bool(R"(return strings.contains("abcd-effe-ssf-fd", "zzz") === false;)", true);
}

TEST(StringsFuncsTest, ContainsAny) {
    expect_script_bool(R"(return strings.contains_any("abcd-effe-ssf-fd", "ccddeezzz") === true;)", true);
    expect_script_bool(R"(return strings.contains_any("abcd", "xyz") === false;)", true);
}

TEST(StringsFuncsTest, Index) {
    expect_script_bool(R"(return strings.index("aabbcc", "bcc") === 3;)", true);
    expect_script_int(R"(return strings.index("aabbcc", "bcc");)", 3);
}

TEST(StringsFuncsTest, IndexAny) { expect_script_bool(R"(return strings.indexAny("acsdfds", "rss") === 2;)", true); }

TEST(StringsFuncsTest, LastIndex) { expect_script_bool(R"(return strings.lastIndex("cabcd", "c") === 3;)", true); }

TEST(StringsFuncsTest, LastIndexAny) {
    expect_script_bool(R"(return strings.lastIndexAny("cabcd", "dcz") === 4;)", true);
    expect_script_bool(R"(return strings.lastIndexAny("abc", "xyz") === -1;)", true);
}

TEST(StringsFuncsTest, Repeat) { expect_script_bool(R"(return strings.repeat("acd", 3) === "acdacdacd";)", true); }

TEST(StringsFuncsTest, RepeatPreservesUtf16Units) {
    // Repeating a multi-byte pattern keeps UTF-16 unit counting exact;
    // substring indexes by UTF-16 units, so a corrupted utf16_len on the
    // repeated result would mis-slice or throw.
    expect_script_string(R"(return strings.repeat("é", 3);)", "ééé");
    expect_script_string(R"(return strings.substring(strings.repeat("aé", 2), 1, 3);)", "éa");
    expect_script_string(R"(return strings.substring(strings.repeat("aé", 3), 4, 5);)", "a");
}

TEST(StringsFuncsTest, Substring) {
    expect_script_bool(R"(return strings.substring("0123456789", 3) === "3456789" )"
                       R"(&& strings.substring("0123456789", 3, 6) === "345";)",
                       true);
}

TEST(StringsFuncsTest, ToString) {
    expect_script_bool(R"(return strings.toString(null) === "null" )"
                       R"(&& strings.toString({}) === "<ObjectNode>" && strings.toString(3.5) === "3.5";)",
                       true);
}

// ---- edge cases ----

TEST(StringsFuncsTest, SplitNoSeparatorReturnsSingleElement) {
    expect_script_bool(R"(let a = strings.split("abc"); return length(a) === 1 && a[0] === "abc";)", true);
}

TEST(StringsFuncsTest, SplitEmptyTextIsEmptyArray) {
    expect_script_bool(R"(return length(strings.split("", ",")) === 0;)", true);
}

TEST(StringsFuncsTest, SplitSeparatorIsCodepointSet) {
    // The separator is a SET of code points: ',' and ';' both split, adjacent
    // separators collapse (no empty tokens), trailing separator yields no token.
    expect_script_bool(R"(let a = strings.split("a,b;c,", ",;"); )"
                       R"(return length(a) === 3 && a[0] === "a" && a[1] === "b" && a[2] === "c";)",
                       true);
    expect_script_bool(R"(let a = strings.split("a--b", "-"); )"
                       R"(return length(a) === 2 && a[0] === "a" && a[1] === "b";)",
                       true);
}

TEST(StringsFuncsTest, NonTextInputSoftFailure) {
    // hasPrefix returns false; toLower/index return null (Java parity).
    expect_script_bool(R"(return strings.hasPrefix(123, "1") === false;)", true);
    expect_script_bool(R"(return strings.hasSuffix(123, "1") === false;)", true);
    expect_script_null(R"(return strings.toLower(123);)");
    expect_script_null(R"(return strings.toUpper(123);)");
    expect_script_null(R"(return strings.trim(123);)");
    expect_script_null(R"(return strings.split(123, ",");)");
    expect_script_null(R"(return strings.index(123, "x");)");
    expect_script_null(R"(return strings.contains(123, "x");)");
    expect_script_null(R"(return strings.substring(123, 0);)");
}

TEST(StringsFuncsTest, EmptyNeedle) {
    expect_script_bool(R"(return strings.contains("abc", "") === true;)", true);
    expect_script_int(R"(return strings.index("abc", "");)", 0);
    expect_script_int(R"(return strings.lastIndex("abc", "");)", 3);
    expect_script_bool(R"(return strings.hasPrefix("abc", "") === true;)", true);
}

TEST(StringsFuncsTest, IndexNotFound) {
    expect_script_int(R"(return strings.index("abc", "z");)", -1);
    expect_script_int(R"(return strings.lastIndex("abc", "z");)", -1);
    expect_script_int(R"(return strings.indexAny("abc", "xyz");)", -1);
}

TEST(StringsFuncsTest, RepeatEdges) {
    expect_script_string(R"(return strings.repeat("abc", 0);)", "");
    expect_script_string(R"(return strings.repeat("abc", 1);)", "abc");
    expect_script_string(R"(return strings.repeat("", 5);)", "");
    expect_script_null(R"(return strings.repeat("abc", -1);)");
    expect_script_null(R"(return strings.repeat("abc", "x");)");
}

TEST(StringsFuncsTest, SubstringEdges) {
    expect_script_string(R"(return strings.substring("abc", 10);)", "");
    expect_script_string(R"(return strings.substring("abc", 2, 2);)", "");
    expect_script_string(R"(return strings.substring("abc", -1, 2);)", "ab"); // start clamped to 0
    expect_script_string(R"(return strings.substring("abc", 0);)", "abc"); // j>=len, i==0 -> original
    expect_script_string(R"(return strings.substring("abc", 1);)", "bc");
}

// ---- huge-float count/index coercion (UB-free saturation) ----

// Java's (int)double saturates at the int32 bounds; a bare double->int64 cast
// is UB for finite magnitudes beyond 2^63 (x86-64 cvttsd2si silently yields
// INT64_MIN, flipping the sign of a positive count).
TEST(StringsFuncsTest, RepeatHugeFloatCountSaturatesThenCaps) {
    {
        GcHeap heap;
        auto result = run_script(R"(return strings.repeat("ab", 1e300);)", heap);
        ASSERT_TRUE(result.is_abort());
        EXPECT_EQ(result.abort().reason, ScriptAbortReason::OutOfMemory);
    }
    {
        GcHeap heap;
        auto result = run_script(R"(return strings.repeat("ab", 1e308 + 1e308);)", heap); // +Inf
        ASSERT_TRUE(result.is_abort());
        EXPECT_EQ(result.abort().reason, ScriptAbortReason::OutOfMemory);
    }
    expect_script_string(R"(return strings.repeat("ab", (1e308 + 1e308) % 2);)", ""); // NaN -> 0
    expect_script_string(R"(return strings.repeat("ab", 2.9);)", "abab"); // truncate toward zero
}

TEST(StringsFuncsTest, SubstringHugeFloatIndicesSaturate) {
    expect_script_string(R"(return strings.substring("hello", 1e300);)", ""); // start >= len
    expect_script_string(R"(return strings.substring("hello", 0, 1e300);)", "hello"); // end >= len
    expect_script_string(R"(return strings.substring("hello", -1e300);)", "hello"); // start clamps to 0
    expect_script_string(R"(return strings.substring("hello", 1, -1e300);)", ""); // end <= start
    expect_script_string(R"(return strings.substring("hello", 1.9, 4.2);)", "ell"); // truncate toward zero
}

TEST(StringsFuncsTest, ToStringVariants) {
    expect_script_string(R"(return strings.toString();)", "");
    expect_script_string(R"(return strings.toString(42);)", "42");
    expect_script_string(R"(return strings.toString(true);)", "true");
    expect_script_string(R"(return strings.toString(false);)", "false");
    expect_script_string(R"(return strings.toString([1, 2]);)", "<ArrayNode>");
}

// ---- UTF-16 index model (supplementary code points) ----

TEST(StringsFuncsTest, Utf16LengthAndIndex) {
    // "a𝄞b": a(1) + 𝄞(2 u16 units) + b(1) = 4 UTF-16 units.
    expect_script_int("return length(" + quote(kSuppText) + ");", 4);
    // index of "𝄞" is the UTF-16 index of its high surrogate = 1.
    expect_script_int("return strings.index(" + quote(kSuppText) + ", " + quote(kSupp) + ");", 1);
}

TEST(StringsFuncsTest, Utf16Substring) {
    expect_script_string("return strings.substring(" + quote(kSuppText) + ", 0, 1);", "a");
    expect_script_string("return strings.substring(" + quote(kSuppText) + ", 1, 3);", kSupp);
    expect_script_string("return strings.substring(" + quote(kSuppText) + ", 0, 3);", std::string("a") + kSupp);
    expect_script_string("return strings.substring(" + quote(kSuppText) + ", 3);", "b");
}

TEST(StringsFuncsTest, Utf16IndexAny) {
    // 'b' sits at UTF-16 index 3 (after the 2-unit supplementary).
    expect_script_int("return strings.indexAny(" + quote(kSuppText) + ", \"b\");", 3);
    expect_script_int("return strings.lastIndexAny(" + quote(kSuppText) + ", \"b\");", 3);
}
