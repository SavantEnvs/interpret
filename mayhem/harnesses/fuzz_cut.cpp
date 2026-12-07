// Binning: GetHistogramCutCount, CutQuantile, CutUniform, CutWinsorized over raw doubles (NaN/inf
// included), then Discretize with the produced cuts and SuggestGraphBounds over them — the
// preprocessing the Python package runs on every numeric column.
#include <cmath>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "libebm.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
   FuzzedDataProvider fdp(data, size);
   const int which = fdp.ConsumeIntegralInRange<int>(0, 2);
   IntEbm cCuts = fdp.ConsumeIntegralInRange<IntEbm>(0, 32);
   const IntEbm minSamplesBin = fdp.ConsumeIntegralInRange<IntEbm>(0, 8);
   const BoolEbm isRounded = fdp.ConsumeBool() ? EBM_TRUE : EBM_FALSE;
   std::vector<double> vals;
   while(fdp.remaining_bytes() >= sizeof(double) && vals.size() < 512)
      vals.push_back(fdp.ConsumeFloatingPoint<double>());
   const IntEbm cSamples = static_cast<IntEbm>(vals.size());
   const double* pVals = vals.empty() ? nullptr : vals.data();

   GetHistogramCutCount(cSamples, pVals);
   std::vector<double> cuts(static_cast<size_t>(cCuts) + 1);
   ErrorEbm err = Error_None;
   if(0 == which) {
      err = CutQuantile(cSamples, pVals, minSamplesBin, isRounded, &cCuts, cuts.data());
   } else if(1 == which) {
      cCuts = CutUniform(cSamples, pVals, cCuts, cuts.data());
      if(cCuts < 0)
         err = Error_IllegalParamVal;
   } else {
      err = CutWinsorized(cSamples, pVals, &cCuts, cuts.data());
   }
   if(Error_None != err || cCuts < 0)
      return 0;
   // Discretize's caller contract (shared/libebm/Discretize.cpp, debug check before binning): cuts are
   // finite and strictly increasing. Only feed it cut sets that meet it.
   for(IntEbm i = 0; i < cCuts; ++i) {
      const double c = cuts[static_cast<size_t>(i)];
      if(!std::isfinite(c) || (0 < i && !(cuts[static_cast<size_t>(i) - 1] < c)))
         return 0;
   }
   std::vector<IntEbm> bins(vals.size() + 1);
   Discretize(cSamples, pVals, cCuts, cuts.data(), bins.data());
   if(0 < cCuts) {
      double lo = 0.0, hi = 0.0;
      double mn = vals.empty() ? 0.0 : vals[0], mx = vals.empty() ? 0.0 : vals[vals.size() - 1];
      SuggestGraphBounds(cCuts, cuts[0], cuts[static_cast<size_t>(cCuts) - 1], mn, mx, &lo, &hi);
   }
   return 0;
}
