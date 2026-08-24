#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#  define NOMINMAX
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#  define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <cstdint>
using namespace std;
#ifndef UNW_FLAG_NHANDLER
static constexpr BYTE UNW_FLAG_NHANDLER  = 0x0;
static constexpr BYTE UNW_FLAG_EHANDLER  = 0x1;
static constexpr BYTE UNW_FLAG_UHANDLER  = 0x2;
static constexpr BYTE UNW_FLAG_CHAININFO = 0x4;
#endif
