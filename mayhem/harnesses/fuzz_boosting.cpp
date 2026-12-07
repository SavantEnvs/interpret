// Boosting: CreateBooster on a Measure*/Fill*-built dataset, then a few rounds of
// GenerateTermUpdate / GetTermUpdateSplits / GetTermUpdate / SetTermUpdate / ApplyTermUpdate and
// Get*TermScores, all with fuzzer-chosen hyper-parameters (the same call sequence the Python
// package's EBM fit drives through ctypes; modelled on shared/libebm/tests/libebm_test.cpp TestBoost).
#include <vector>

#include "ebm_fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
   FuzzedDataProvider fdp(data, size);
   FuzzDataSet ds;
   if(!BuildDataSet(fdp, ds, 3))
      return -1;
   const bool regression = Task_Regression == ds.countClasses;
   const IntEbm cFeatures = static_cast<IntEbm>(ds.features.size());

   const CreateBoosterFlags createFlags = fdp.ConsumeIntegral<CreateBoosterFlags>() & 0x7;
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
      initScores.push_back(0.0); // keep the pointer non-null when no sample is included
   }
   std::vector<double> intercept;
   const bool useIntercept = fdp.ConsumeBool();
   for(IntEbm i = 0; i < cScores; ++i)
      intercept.push_back(fdp.ConsumeFloatingPointInRange<double>(-5.0, 5.0));

   const size_t cTerms = fdp.ConsumeIntegralInRange<size_t>(0, 3);
   std::vector<IntEbm> dimCounts;
   std::vector<IntEbm> featIdx;
   std::vector<std::vector<IntEbm>> terms;
   for(size_t t = 0; t < cTerms; ++t) {
      const IntEbm cDims = fdp.ConsumeIntegralInRange<IntEbm>(0, cFeatures < 3 ? cFeatures : 3);
      dimCounts.push_back(cDims);
      std::vector<IntEbm> term;
      for(IntEbm d = 0; d < cDims; ++d) {
         const IntEbm f = fdp.ConsumeIntegralInRange<IntEbm>(0, cFeatures - 1);
         featIdx.push_back(f);
         term.push_back(f);
      }
      terms.push_back(term);
   }
   const IntEbm cInnerBags = fdp.ConsumeIntegralInRange<IntEbm>(0, 3);
   const char* objective = PickObjective(fdp, regression);

   std::vector<unsigned char> rng(static_cast<size_t>(MeasureRNG()));
   InitRNG(fdp.ConsumeIntegral<SeedEbm>(), rng.data());

   BoosterHandle booster = nullptr;
   ErrorEbm err = CreateBooster(rng.data(), ds.data(), useIntercept ? intercept.data() : nullptr,
         useBag ? bag.data() : nullptr, useInit ? initScores.data() : nullptr, static_cast<IntEbm>(cTerms),
         dimCounts.empty() ? nullptr : dimCounts.data(), featIdx.empty() ? nullptr : featIdx.data(), cInnerBags,
         createFlags, AccelerationFlags_NONE, objective, nullptr, &booster);
   if(Error_None != err || nullptr == booster)
      return 0;

   BoosterHandle view = nullptr;
   if(fdp.ConsumeBool() && Error_None == CreateBoosterView(booster, &view)) {
      FreeBooster(view);
   }

   const size_t cRounds = fdp.ConsumeIntegralInRange<size_t>(1, 4);
   for(size_t r = 0; r < cRounds && 0 != cTerms; ++r) {
      const IntEbm iTerm = fdp.ConsumeIntegralInRange<IntEbm>(0, static_cast<IntEbm>(cTerms) - 1);
      const std::vector<IntEbm>& term = terms[static_cast<size_t>(iTerm)];
      std::vector<IntEbm> leavesMax;
      std::vector<MonotoneDirection> direction;
      size_t cTensor = static_cast<size_t>(cScores);
      for(IntEbm f : term) {
         leavesMax.push_back(fdp.ConsumeIntegralInRange<IntEbm>(0, 9));
         direction.push_back(fdp.ConsumeIntegralInRange<MonotoneDirection>(-1, 1));
         const IntEbm cBins = ds.features[static_cast<size_t>(f)].countBins;
         cTensor *= static_cast<size_t>(cBins < 1 ? 1 : cBins);
      }
      leavesMax.push_back(0);
      direction.push_back(0);
      const TermBoostFlags boostFlags = fdp.ConsumeIntegral<TermBoostFlags>() & 0x7FF;
      const double learningRate = fdp.ConsumeFloatingPointInRange<double>(0.0, 1.0);
      const IntEbm minSamplesLeaf = fdp.ConsumeIntegralInRange<IntEbm>(0, 6);
      const double minHessian = fdp.ConsumeFloatingPointInRange<double>(0.0, 1.0);
      const double regAlpha = fdp.ConsumeFloatingPointInRange<double>(0.0, 2.0);
      const double regLambda = fdp.ConsumeFloatingPointInRange<double>(0.0, 2.0);
      const double maxDeltaStep = fdp.ConsumeFloatingPointInRange<double>(0.0, 5.0);
      const IntEbm minCategorySamples = fdp.ConsumeIntegralInRange<IntEbm>(0, 6);
      const double categoricalSmoothing = fdp.ConsumeFloatingPointInRange<double>(0.0, 20.0);
      const IntEbm maxCategoricalThreshold = fdp.ConsumeIntegralInRange<IntEbm>(0, 64);
      const double categoricalInclusionPercent = fdp.ConsumeFloatingPointInRange<double>(0.0, 1.0);
      double gain = 0.0;
      err = GenerateTermUpdate(rng.data(), booster, iTerm, boostFlags, learningRate, minSamplesLeaf, minHessian,
            regAlpha, regLambda, maxDeltaStep, minCategorySamples, categoricalSmoothing, maxCategoricalThreshold,
            categoricalInclusionPercent, leavesMax.data(), direction.data(), &gain);
      if(Error_None != err)
         continue;
      for(size_t d = 0; d < term.size(); ++d) {
         const IntEbm cBins = ds.features[static_cast<size_t>(term[d])].countBins;
         std::vector<IntEbm> splits(static_cast<size_t>(cBins < 2 ? 1 : cBins));
         IntEbm cSplits = cBins < 1 ? 0 : cBins - 1;
         GetTermUpdateSplits(booster, static_cast<IntEbm>(d), &cSplits, splits.data());
      }
      std::vector<double> tensor(cTensor + 1);
      if(Error_None != GetTermUpdate(booster, tensor.data()))
         continue;
      if(fdp.ConsumeBool()) {
         for(size_t i = 0; i < cTensor; ++i)
            tensor[i] = fdp.ConsumeFloatingPointInRange<double>(-1.0, 1.0);
         if(Error_None != SetTermUpdate(booster, iTerm, tensor.data()))
            continue;
      }
      double metric = 0.0;
      ApplyTermUpdate(booster, &metric);
   }
   for(size_t t = 0; t < cTerms; ++t) {
      size_t cTensor = static_cast<size_t>(cScores);
      for(IntEbm f : terms[t]) {
         const IntEbm cBins = ds.features[static_cast<size_t>(f)].countBins;
         cTensor *= static_cast<size_t>(cBins < 1 ? 1 : cBins);
      }
      std::vector<double> scores(cTensor + 1);
      GetBestTermScores(booster, static_cast<IntEbm>(t), scores.data());
      GetCurrentTermScores(booster, static_cast<IntEbm>(t), scores.data());
   }
   FreeBooster(booster);
   return 0;
}
