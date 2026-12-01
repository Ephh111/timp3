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
#include "transpositionCipher.h"

SUITE(KeyTest) {
    TEST(ValidPositiveKey) {
        CHECK_EQUAL(L"ИТРЕПВ", transpositionCipher(3).encrypt(L"ПРИВЕТ"));
    }
    TEST(ZeroKey) {
        CHECK_THROW(transpositionCipher(0), cipher_error);
    }
    TEST(NegativeKey) {
        CHECK_THROW(transpositionCipher(-1), cipher_error);
    }
    TEST(KeyOne) {
        CHECK_THROW(transpositionCipher(1), cipher_error);
    }
}

SUITE(EncryptTest) {
    TEST(UpCaseString) {
       
        CHECK_EQUAL(L"ИТРЕПВ", transpositionCipher(3).encrypt(L"ПРИВЕТ"));
    }
    TEST(LowCaseString) {
       
        CHECK_EQUAL(L"ИТРЕПВ", transpositionCipher(3).encrypt(L"привет"));
    }
    TEST(StringWithWhitespaceAndPunct) {
     
        CHECK_EQUAL(L"ЗЮЕАНН", transpositionCipher(3).encrypt(L"НЕ ЗНАЮ!"));
    }
    TEST(KeyGreaterThanTextLength) {
       
        CHECK_THROW(transpositionCipher(4).encrypt(L"КОТ"), cipher_error);
    }
    TEST(EmptyString) {
      
        CHECK_THROW(transpositionCipher(3).encrypt(L""), cipher_error);
    }
    TEST(NoAlphaString) {
        
        CHECK_THROW(transpositionCipher(3).encrypt(L"1234"), cipher_error);
    }
}

SUITE(DecryptTest) {
    TEST(UpCaseString) {
        CHECK_EQUAL(L"ПРИВЕТ", transpositionCipher(3).decrypt(L"ИТРЕПВ"));
    }
    TEST(LowCaseString) {
        CHECK_THROW(transpositionCipher(3).decrypt(L"итрепв"), cipher_error);
    }
    TEST(DigitsString) {
        CHECK_THROW(transpositionCipher(3).decrypt(L"ИТР123"), cipher_error);
    }
    TEST(PunctString) {
        CHECK_THROW(transpositionCipher(3).decrypt(L"ИТР,ЕПВ"), cipher_error);
    }
    TEST(KeyGreaterThanTextLength) {
        CHECK_THROW(transpositionCipher(4).decrypt(L"КОТ"), cipher_error);
    }
    TEST(EmptyString) {
        CHECK_THROW(transpositionCipher(3).decrypt(L""), cipher_error);
    }
    TEST(SpacesString) {

        CHECK_EQUAL(L"ПРИВЕТМИР ", transpositionCipher(4).decrypt(L"ВИ ИМ РТ ПЕР"));
    }
}

int main(int argc, char** argv) {
    setlocale(LC_ALL, "");
    return UnitTest::RunAllTests();
}