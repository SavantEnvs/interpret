// Shared-dataset blob deserializer: CheckDataSet validates a raw blob (the documented entry point for
// a dataset the caller did not build itself), and only a blob it accepts is read back with
// ExtractDataSetHeader / ExtractNominals / ExtractBinCounts / ExtractTargetClasses.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "libebm.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
   // CheckDataSet(0, ...) means "do not check the size" (CheckDataSet in shared/libebm/dataset_shared.cpp), so a 0-byte
   // input has no declared length to validate against.
   if(0 == size)
      return -1;
   // Exactly `size` bytes, no padding, so ASan sees any read past the declared length. malloc's
   // alignment (>= 16) satisfies the format's 64-bit words.
   void* blob = malloc(size);
   if(nullptr == blob)
      return 0;
   memcpy(blob, data, size);
   if(Error_None == CheckDataSet(static_cast<IntEbm>(size), blob)) {
      IntEbm cSamples = 0, cFeatures = 0, cWeights = 0, cTargets = 0;
      if(Error_None == ExtractDataSetHeader(blob, &cSamples, &cFeatures, &cWeights, &cTargets) && 0 <= cFeatures &&
            0 <= cTargets && cFeatures <= (1 << 20) && cTargets <= (1 << 20)) {
         std::vector<BoolEbm> nominals(static_cast<size_t>(cFeatures) + 1);
         std::vector<IntEbm> binCounts(static_cast<size_t>(cFeatures) + 1);
         std::vector<IntEbm> classCounts(static_cast<size_t>(cTargets) + 1);
         ExtractNominals(blob, cFeatures, nominals.data());
         ExtractBinCounts(blob, cFeatures, binCounts.data());
         ExtractTargetClasses(blob, cTargets, classCounts.data());
      }
   }
   free(blob);
   return 0;
}
