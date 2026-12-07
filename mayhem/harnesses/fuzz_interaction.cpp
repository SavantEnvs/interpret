// Interaction detection: CreateInteractionDetector on a Measure*/Fill*-built dataset, then
// CalcInteractionStrength over fuzzer-chosen feature tuples and hyper-parameters (what the Python
// package's FAST interaction ranking calls; modelled on shared/libebm/tests/libebm_test.cpp TestInteraction).
#include <vector>

#include "ebm_fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
   FuzzedDataProvider fdp(data, size);
   FuzzDataSet ds;
   if(!BuildDataSet(fdp, ds, 4))
      return -1;
   const bool regression = Task_Regression == ds.countClasses;
   const IntEbm cFeatures = static_cast<IntEbm>(ds.features.size());

   const CreateInteractionFlags createFlags = fdp.ConsumeIntegral<CreateInteractionFlags>() & 0x7;
   // BinaryAsMulticlass (flag 0x4) makes a binary task carry 2 scores per sample instead of 1
   const IntEbm cScores = (0 != (createFlags & 0x4) && 2 == ds.countClasses) ? 2 : ds.scoresPerSample();
   std::vector<BagEbm> bag;
   const bool useBag = fdp.ConsumeBool();
   size_t cIncluded = static_cast<size_t>(ds.countSamples);
   if(useBag)
      cIncluded = BuildBag(fdp, ds.countSamples, bag);

   std::vector<double> initScores;
   const bool useInit = fdp.ConsumeBool();
   if(useInit) {
      for(size_t i = 0; i < cIncluded * static_cast<size_t>(cScores); ++i)
         initScores.push_back(fdp.ConsumeFloatingPointInRange<double>(-10.0, 10.0));
      initScores.push_back(0.0);
   }
   std::vector<double> intercept;
   const bool useIntercept = fdp.ConsumeBool();
   for(IntEbm i = 0; i < cScores; ++i)
      intercept.push_back(fdp.ConsumeFloatingPointInRange<double>(-5.0, 5.0));
   const char* objective = PickObjective(fdp, regression);

   InteractionHandle handle = nullptr;
   ErrorEbm err = CreateInteractionDetector(ds.data(), useIntercept ? intercept.data() : nullptr,
         useBag ? bag.data() : nullptr, useInit ? initScores.data() : nullptr, createFlags, AccelerationFlags_NONE,
         objective, nullptr, &handle);
   if(Error_None != err || nullptr == handle)
      return 0;

   const size_t cCalls = fdp.ConsumeIntegralInRange<size_t>(1, 4);
   for(size_t c = 0; c < cCalls; ++c) {
      const IntEbm cDims = fdp.ConsumeIntegralInRange<IntEbm>(0, cFeatures < 4 ? cFeatures : 4);
      std::vector<IntEbm> idx;
      for(IntEbm d = 0; d < cDims; ++d)
         idx.push_back(fdp.ConsumeIntegralInRange<IntEbm>(0, cFeatures - 1));
      idx.push_back(0);
      const CalcInteractionFlags flags = fdp.ConsumeIntegral<CalcInteractionFlags>() & 0x7;
      const IntEbm maxCardinality = fdp.ConsumeIntegralInRange<IntEbm>(0, 64);
      const IntEbm minSamplesLeaf = fdp.ConsumeIntegralInRange<IntEbm>(0, 6);
      const double minHessian = fdp.ConsumeFloatingPointInRange<double>(0.0, 1.0);
      const double regAlpha = fdp.ConsumeFloatingPointInRange<double>(0.0, 2.0);
      const double regLambda = fdp.ConsumeFloatingPointInRange<double>(0.0, 2.0);
      const double maxDeltaStep = fdp.ConsumeFloatingPointInRange<double>(0.0, 5.0);
      double strength = 0.0;
      CalcInteractionStrength(handle, cDims, idx.data(), flags, maxCardinality, minSamplesLeaf, minHessian,
            regAlpha, regLambda, maxDeltaStep, &strength);
   }
   FreeInteractionDetector(handle);
   return 0;
}
