
#include <cstdlib>

// ==========================================
// R1: MEMORY LEAK DETECTION
// ==========================================

void scalarLeak() {
    int* number = new int(42);
}

void arrayLeak() {
    int* numbers = new int[10];
}

void mallocLeak() {
    int* buffer = (int*)malloc(40);
}

void callocLeak() {
    int* buffer = (int*)calloc(10, 4);
}

// ==========================================
// R2: MISMATCHED DEALLOCATION (CWE-762)
// ==========================================

void newFreeMismatch() {
    int* number = new int(42);
    free(number);
}

void mallocDeleteMismatch() {
    int* buffer = (int*)malloc(40);
    delete buffer;
}

void arrayDeleteMismatch() {
    int* numbers = new int[10];
    delete numbers;
}

void scalarArrayDeleteMismatch() {
    int* number = new int(42);
    delete[] number;
}

void callocDeleteMismatch() {
    int* buffer = (int*)calloc(10, 4);
    delete buffer;
}

// ==========================================
// SAFE MEMORY MANAGEMENT
// ==========================================

void safeScalar() {
    int* number = new int(42);
    delete number;
}

void safeArray() {
    int* numbers = new int[10];
    delete[] numbers;
}

void safeMalloc() {
    int* buffer = (int*)malloc(40);
    free(buffer);
}

void safeCalloc() {
    int* buffer = (int*)calloc(10, 4);
    free(buffer);
}
