// Tensor purification: MeasureImpurity and Purify over a fuzzer-shaped tensor (1-4 dims, 1-4 scores
// per cell) with fuzzer-chosen weights, scores, tolerance and flags. Buffer sizes follow libebm.h
// and shared/libebm/tests/PurifyTest.cpp (impurities: one per score per surface bin).
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "libebm.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
   FuzzedDataProvider fdp(data, size);
   const IntEbm cScores = fdp.ConsumeIntegralInRange<IntEbm>(1, 4);
   const IntEbm cDims = fdp.ConsumeIntegralInRange<IntEbm>(1, 4);
   std::vector<IntEbm> lengths;
   size_t cCells = 1;
   for(IntEbm d = 0; d < cDims; ++d) {
      const IntEbm len = fdp.ConsumeIntegralInRange<IntEbm>(1, 6);
      lengths.push_back(len);
      cCells *= static_cast<size_t>(len);
   }
   std::vector<double> weights(cCells);
   for(double& w : weights)
      w = fdp.ConsumeBool() ? fdp.ConsumeFloatingPoint<double>() : fdp.ConsumeFloatingPointInRange<double>(0.0, 10.0);
   std::vector<double> scores(cCells * static_cast<size_t>(cScores));
   for(double& s : scores)
      s = fdp.ConsumeBool() ? fdp.ConsumeFloatingPoint<double>() : fdp.ConsumeFloatingPointInRange<double>(-10.0, 10.0);
   const double tolerance = fdp.ConsumeFloatingPointInRange<double>(0.0, 0.1);
   const BoolEbm randomized = fdp.ConsumeBool() ? EBM_TRUE : EBM_FALSE;
   const BoolEbm multiclassNorm = fdp.ConsumeBool() ? EBM_TRUE : EBM_FALSE;
   const IntEbm iScore = fdp.ConsumeIntegralInRange<IntEbm>(0, cScores - 1);

   MeasureImpurity(cScores, iScore, cDims, lengths.data(), weights.data(), scores.data());

   std::vector<double> impurities(cCells * static_cast<size_t>(cScores) * static_cast<size_t>(cDims) + 1);
   std::vector<double> intercept(static_cast<size_t>(cScores));
   Purify(tolerance, randomized, multiclassNorm, cScores, cDims, lengths.data(), weights.data(), scores.data(),
         impurities.data(), intercept.data());
   return 0;
}
