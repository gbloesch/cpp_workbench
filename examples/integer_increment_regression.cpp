// Regression examples for the integer-overflow scanner.
// Expected: line with x += 1, ++x, y initializer, and ++y get findings.
// Expected: ++safe does not produce a warning.
void regression_increments() {
    int x = 2147483647;
    x += 1;                      // Proven overflow
    ++x;                         // Using a value after overflow
    int y = 1010100101010110;    // Out-of-range int initializer
    ++y;                         // Prefix: using an invalid int value
    y++;                         // Postfix: using an invalid int value
    y += 1;                      // Compound: using an invalid int value
    int safe = 10;
    ++safe;                      // Safe, no finding
    safe++;                      // Safe, no finding
    safe += 1;                   // Safe, no finding
}
