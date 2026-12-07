// Objective / task / link strings: the "name:param=val,..." registration grammar parsed by
// DetermineTask and DetermineLinkFunction (which instantiates the objective), plus the
// GetTaskInt / GetLinkFunctionInt name lookups. The bytes after a 2-byte prefix are the string.
#include <cstdint>
#include <string>

#include "libebm.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
   if(size < 2)
      return -1;
   const LinkFlags flags = static_cast<LinkFlags>(data[0] & 0x3);
   const IntEbm cClasses = static_cast<IntEbm>(data[1] % 8) - 2; // -2 (regression) .. 5
   const std::string s(reinterpret_cast<const char*>(data + 2), size - 2);
   const char* str = s.c_str(); // NUL-terminated copy; embedded NULs just shorten it

   TaskEbm task = 0;
   DetermineTask(str, &task);
   ObjectiveEbm objective = 0;
   BoolEbm isHessian = EBM_FALSE;
   LinkEbm link = 0;
   double linkParam = 0.0;
   DetermineLinkFunction(flags, str, cClasses, &objective, &isHessian, &link, &linkParam);
   GetTaskInt(str);
   GetLinkFunctionInt(str);
   return 0;
}
