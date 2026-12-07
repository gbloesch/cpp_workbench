void overflowExamples() {
    int x = 2147483647;     // max value for an int 
    x += 1;                 // Possible overflow
    ++x;                    // Possible overflow
    int bad = 2147483647 + 1; // Definite constant overflow
    int safe = 10 + 20;     // No overflow warning
}
