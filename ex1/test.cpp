#include <locale>
#include <codecvt>
#include <iostream>
#include <string>

inline std::ostream& operator<<(std::ostream& os, const std::wstring& wstr) {
    for (wchar_t c : wstr) {
        os << static_cast<char>(c);
    }
    return os;
}

#include <UnitTest++/UnitTest++.h>
#include "modAlphaCipher.h"

SUITE(KeyTest) {
    TEST(ValidKey) {
        CHECK_EQUAL(L"БВГБВ", modAlphaCipher(L"БВГ").encrypt(L"ААААА"));
    }
    TEST(LongKey) {
        CHECK_EQUAL(L"БВГДЕ", modAlphaCipher(L"БВГДЕЁЖЗИЙ").encrypt(L"ААААА"));
    }
    TEST(LowCaseKey) {
        CHECK_EQUAL(L"БВГБВ", modAlphaCipher(L"бвг").encrypt(L"ААААА"));
    }
    TEST(DigitsInKey) {
        CHECK_THROW(modAlphaCipher(L"Б2"), cipher_error);
    }
    TEST(PunctuationInKey) {
        CHECK_THROW(modAlphaCipher(L"Б,В"), cipher_error);
    }
    TEST(WhitespaceInKey) {
        CHECK_THROW(modAlphaCipher(L"Б В"), cipher_error);
    }
    TEST(EmptyKey) {
        CHECK_THROW(modAlphaCipher(L""), cipher_error);
    }
    TEST(WeakKey) {
        CHECK_THROW(modAlphaCipher(L"AAA"), cipher_error);
    }
}

SUITE(EncryptTest) {
    TEST(UpCaseString) {
        CHECK_EQUAL(L"ЛСФУБАТУСПЛБ", modAlphaCipher(L"Б").encrypt(L"КРУТАЯСТРОКА"));
    }
    TEST(LowCaseString) {
        CHECK_EQUAL(L"ЛСФУБАТУСПЛБ", modAlphaCipher(L"Б").encrypt(L"крутаястрока"));
    }
    TEST(StringWithWhitespaceAndPunct) {
        CHECK_EQUAL(L"ЛСФУБАТУСПЛБ", modAlphaCipher(L"Б").encrypt(L"КРУТАЯ СТРОКА!"));
    }
    TEST(StringWithNumbers) {
        CHECK_EQUAL(L"ТОПГЬНГПЕПН", modAlphaCipher(L"Б").encrypt(L"С Новым 2026 годом"));
    }
    TEST(EmptyString) {
        CHECK_THROW(modAlphaCipher(L"Б").encrypt(L""), cipher_error);
    }
    TEST(NoAlphaString) {
        CHECK_THROW(modAlphaCipher(L"Б").encrypt(L"1234+8765=9999"), cipher_error);
    }
    TEST(MaxShiftKey) {
        CHECK_EQUAL(L"ЙПТСЮЯРСНЙЮ", modAlphaCipher(L"Я").encrypt(L"КРУТАЯСТРОКА"));
    }
}

SUITE(DecryptTest) {
    TEST(UpCaseString) {
        CHECK_EQUAL(L"КРУТАЯСТРОКА", modAlphaCipher(L"Б").decrypt(L"ЛСФУБАТУСПЛБ"));
    }
    TEST(LowCaseString) {
        CHECK_THROW(modAlphaCipher(L"Б").decrypt(L"лсфубатусплб"), cipher_error);
    }
    TEST(WhitespaceString) {
        CHECK_THROW(modAlphaCipher(L"Б").decrypt(L"ЛСФУБА ТУСПЛБ"), cipher_error);
    }
    TEST(DigitsString) {
        CHECK_THROW(modAlphaCipher(L"Б").decrypt(L"ТОПГЬ2026НГПЕПН"), cipher_error);
    }
    TEST(PunctString) {
        CHECK_THROW(modAlphaCipher(L"Б").decrypt(L"ЛСФУБ,АТУСПЛБ"), cipher_error);
    }
    TEST(EmptyString) {
        CHECK_THROW(modAlphaCipher(L"Б").decrypt(L""), cipher_error);
    }
    TEST(MaxShiftKey) {
        CHECK_EQUAL(L"КРУТАЯСТРОКА", modAlphaCipher(L"Я").decrypt(L"ЙПТСЮЯРСНЙЮ"));
    }
}

int main(int argc, char** argv) {
    setlocale(LC_ALL, "");
    return UnitTest::RunAllTests();
}