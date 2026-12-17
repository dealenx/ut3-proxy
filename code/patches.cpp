#include <Windows.h>
#include <assert.h>
#include <string.h>

#include "CDetour.h"
#define EXE_BASE_ADDRESS 0x400000

void GSMD5Print(unsigned char digest[16], char output[33])
{
	static const char hex_digits[] = "0123456789abcdef";
	unsigned int i;

	for (i = 0; i < 16; i++)
	{
		output[i * 2] = hex_digits[digest[i] / 16];
		output[i * 2 + 1] = hex_digits[digest[i] % 16];
	}
	output[32] = '\0';
}


void write_string_offset(void* address, int string_len, const char* string) {

	void* write_address = (void*)((ptrdiff_t) (ptrdiff_t)address);
	DWORD oldProtect;

	// The game's buffers are fixed size and most of our names are shorter than the ones they
	// replace, so the tail is zero-filled: never read string_len bytes off a shorter literal.
	char buffer[512];
	assert(string_len > 0 && string_len <= (int)sizeof(buffer));
	memset(buffer, 0, string_len);
	size_t copy_len = strlen(string);
	if (copy_len > (size_t)string_len) copy_len = string_len;
	memcpy(buffer, string, copy_len);

	BOOL success = VirtualProtect(write_address, string_len, PAGE_READWRITE, &oldProtect);


	assert(success);
	SIZE_T numWritten = 0;
	success = WriteProcessMemory(GetCurrentProcess(), write_address, buffer, string_len, &numWritten);
	assert(success);

	DWORD protect;
	success = VirtualProtect(write_address, string_len, oldProtect, &protect);

	assert(success);

}
void perform_ut3_patches() {
	// UT3.sk (ut3.sk), the master that replaced GameSpy/OpenSpy in December 2026; names and the
	// public key are the ones their own dinput8.dll writes, byte for byte. gpsp/gpcm answer on
	// TCP 29900 (login challenge), search on 29901, and the web services on TCP 80. OpenSpy's
	// hostnames no longer resolve, so there is nothing else left to point these at.
	write_string_offset((void*)0x01D2AE70, 17, "ut3.sk"); //updated

	write_string_offset((void*)0x01D2A738, 17, "ut3.sk"); //updated
	write_string_offset((void*)0x01D27DB8, 25, "ut3.sk"); //updated
	write_string_offset((void*)0x01D2E18C, 20, "ut3.sk"); //updated

	write_string_offset((void*)0x01B3D338, 64, "http://ut3.sk/SakeStorageServer/StorageServer.asmx"); //updated
	write_string_offset((void*)0x01D27CA0, 64, "http://ut3.sk/SakeStorageServer/StorageServer.asmx"); //new
	write_string_offset((void*)0x01B3D3E8, 77, "http://ut3.sk/CompetitionService/CompetitionService.asmx"); //updated
	write_string_offset((void*)0x01D27AD0, 77, "http://ut3.sk/CompetitionService/CompetitionService.asmx"); //new
	write_string_offset((void*)0x01D29634, 22, "ut3.sk"); //updated 
	// 22 bytes is what the game and UT3.sk's own dinput8.dll both write here, so the path is cut.
	write_string_offset((void*)0x01D27E90, 22, "http://ut3.sk/motd/motd.asp"); //updated
	write_string_offset((void*)0x01D27E28, 42, "http://ut3.sk/motd/vercheck.asp"); //updated
	write_string_offset((void*)0x01D27F08, 42, "http://ut3.sk/motd/vercheck.asp"); //new

	write_string_offset((void*)0x01D27380, 64, "http://ut3.sk/AuthService/AuthService.asmx\x00"); //updated

	write_string_offset((void*)0x01B47550, 257, "cac6c5f4dff0f255b46f5a79f4f368c3a90d78c4ff96eea06be2515798b09add6f122335d9f478b45e033a7de230f81d16acbdb136e3860c03f7e101015f229c305f2177690e002d09a076e31d786b9761744be3e0cd273be7d0a7687d2d2cf8f23a459cd2802ca99b692d352510656a5ea50a541b9b6ed21df50da3a116913b"); //updated

	CDetour detour;

	if (detour.Create((BYTE*)0x01243B08, (const BYTE*)GSMD5Print, DETOUR_TYPE_CALL_FUNC, 5) == 0) {
		OutputDebugString("Failed to detour GSMD5Print (#1)");
		::ExitProcess(0); // exit the hard way
	}

	if (detour.Create((BYTE*)0x0123E9B2, (const BYTE*)GSMD5Print, DETOUR_TYPE_CALL_FUNC, 5) == 0) {
		OutputDebugString("Failed to detour GSMD5Print (#2)");
		::ExitProcess(0); // exit the hard way
	}

	if (detour.Create((BYTE*)0x0123D33A, (const BYTE*)GSMD5Print, DETOUR_TYPE_CALL_FUNC, 5) == 0) {
		OutputDebugString("Failed to detour GSMD5Print (#3)");
		::ExitProcess(0); // exit the hard way
	}
}