#pragma once
#include "cpp_model.hpp"
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>

// Conservative heuristic: report signed-int overflow only when both values
// are established (literal values or simple straight-line constant assignments).
// Unknown operands are deliberately silent. This is not full C++ range analysis.
template <typename Emit>
void scanIntegerOverflow(const CppModel& model, Emit emit) {
    auto at = [&](int i) -> std::string { return model.at(i); };
    constexpr int64_t minimum = std::numeric_limits<int32_t>::min();
    constexpr int64_t maximum = std::numeric_limits<int32_t>::max();
    auto literal = [&](int i, int64_t& value) -> bool {
        const std::string s = at(i);
        if (s.empty()) return false;
        for (char c : s) if (c < '0' || c > '9') return false;
        try { value = std::stoll(s); return true; }
        catch (...) { return false; }
    };
    for (const auto& f : model.functions) {
        std::set<std::string> signedInts;
        std::map<std::string, int64_t> known;
        std::set<std::string> invalid; // An earlier proven overflow or out-of-range int initializer.
        for (int i = f.paramsBegin; i + 1 < f.paramsEnd; ++i)
            if (at(i) == "int" && model.tokens[i + 1].identifier &&
                at(i - 1) != "unsigned") signedInts.insert(at(i + 1));

        // The simple constant tracker is valid only before control flow.
        // Literal-vs-literal checks still run after branches or loops.
        bool straightLine = true;
        auto operand = [&](int i, int64_t& value) -> bool {
            if (literal(i, value)) return true;
            auto k = known.find(at(i));
            if (straightLine && k != known.end()) { value = k->second; return true; }
            return false;
        };
        auto report = [&](int token) {
            emit(token, "integer.overflow-proven",
                 "Integer overflow: arithmetic exceeds the signed 32-bit int range.",
                 "Operands have known values; signed 32-bit range is -2147483648 to 2147483647. Validate operands or use checked/wider arithmetic.");
        };
        for (int i = f.body.begin + 1; i + 1 < f.body.end; ++i) {
            const auto op = at(i);
            if (op == "if" || op == "for" || op == "while" || op == "do" ||
                op == "switch" || op == "try" || op == "catch" || op == "goto") {
                known.clear();
                invalid.clear(); // Control-flow paths cannot be merged by this tracker.
                straightLine = false;
            }
            if (op == "int" && model.tokens[i + 1].identifier &&
                at(i - 1) != "unsigned" && at(i - 1) != "::")
                signedInts.insert(at(i + 1));

            if (op == "=" && i > f.body.begin && signedInts.count(at(i - 1))) {
                int64_t v = 0;
                const std::string name = at(i - 1);
                const bool singleValue = at(i + 2) == ";";
                // In `y = y + 7`, keep y's previous state until the + is
                // analyzed. Clearing it at '=' hides both previous invalid
                // values and proven overflows in ordinary self-assignments.
                const bool selfArithmetic = !singleValue && at(i + 1) == name &&
                    (at(i + 2) == "+" || at(i + 2) == "-" || at(i + 2) == "*") &&
                    at(i + 4) == ";";
                if (selfArithmetic) {
                    // The arithmetic handler below updates or invalidates y.
                } else if (straightLine && singleValue && operand(i + 1, v)) {
                    if (v < minimum || v > maximum) {
                        emit(i + 1, "integer.out-of-range-initializer",
                             "Integer out of range: this value cannot be represented by a signed 32-bit int.",
                             "Use an appropriately wider integer type and literal suffix, or choose a value within the int range.");
                        known.erase(name);
                        invalid.insert(name);
                    } else {
                        known[name] = v;
                        invalid.erase(name);
                    }
                } else {
                    known.erase(name);
                    invalid.erase(name);
                }
            }
            if (op == "++" || op == "--") {
                // Prefix ++x or postfix x++.
                const std::string name = model.tokens[i + 1].identifier ? at(i + 1) : at(i - 1);
                if (!signedInts.count(name)) continue;
                if (invalid.count(name)) {
                    emit(i, "integer.after-invalid-value",
                         "Unsafe integer operation: '" + name +
                         "' already overflowed or was initialized out of range.",
                         "Review the earlier overflow or out-of-range assignment before using '" + name + "' again.");
                    continue;
                }
                auto k = known.find(name);
                if (straightLine && k != known.end()) {
                    int64_t value = k->second + (op == "++" ? 1 : -1);
                    if (value < minimum || value > maximum) { report(i); known.erase(name); invalid.insert(name); }
                    else k->second = value;
                } else known.erase(name);
                continue;
            }
            if (op != "+" && op != "-" && op != "*" &&
                op != "+=" && op != "-=" && op != "*=") continue;
            if (i <= f.body.begin || at(i - 1) == "=" || at(i - 1) == "(" ||
                at(i - 1) == "," || at(i - 1) == "return") continue;
            if (at(i + 1) == "+" || at(i + 1) == "-") continue;

            const bool compound = op == "+=" || op == "-=" || op == "*=";
            const bool selfAssignment = !compound && at(i - 2) == "=" &&
                at(i - 3) == at(i - 1) && signedInts.count(at(i - 1)) &&
                at(i + 2) == ";";
            // A known-invalid operand should not silently disappear from tracking.
            // Report subsequent use rather than pretending to prove a new overflow.
            const std::string leftName = at(i - 1);
            const std::string rightName = at(i + 1);
            if (invalid.count(leftName) || invalid.count(rightName)) {
                const std::string name = invalid.count(leftName) ? leftName : rightName;
                emit(i, "integer.after-invalid-value",
                     "Unsafe integer operation: '" + name +
                     "' already overflowed or was initialized out of range.",
                     "Review the earlier overflow or out-of-range assignment before using '" + name + "' again.");
                if (compound || selfAssignment) { known.erase(leftName); invalid.insert(leftName); }
                continue;
            }
            bool signedContext = signedInts.count(at(i - 1)) || signedInts.count(at(i + 1));
            // int result = <arithmetic>
            if (!signedContext && i >= f.body.begin + 3 &&
                at(i - 2) == "=" && signedInts.count(at(i - 3))) signedContext = true;
            if (!signedContext) continue;
            int64_t lhs = 0, rhs = 0;
            bool leftKnown = operand(i - 1, lhs), rightKnown = operand(i + 1, rhs);
            if (!leftKnown || !rightKnown) {
                if (compound || selfAssignment) known.erase(at(i - 1));
                continue;
            }
            int64_t result = 0;
            if (op == "+" || op == "+=") result = lhs + rhs;
            else if (op == "-" || op == "-=") result = lhs - rhs;
            else result = lhs * rhs; // int32 operands: product fits in int64
            if (result < minimum || result > maximum) {
                report(i);
                if (compound || selfAssignment) { known.erase(at(i - 1)); invalid.insert(at(i - 1)); }
            } else if ((compound || selfAssignment) && straightLine) {
                known[at(i - 1)] = result;
                invalid.erase(at(i - 1));
            }
        }
    }
}
