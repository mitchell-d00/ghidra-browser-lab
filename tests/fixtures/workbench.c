#include <stdio.h>
int helper(int value) {
    volatile int adjusted = value + 3;
    if (adjusted > 10) return adjusted * 2;
    return adjusted - 1;
}
int main(int argc, char **argv) {
    int result = helper(argc);
    puts("BROWSER_LAB_OWNED_FIXTURE");
    return result;
}
