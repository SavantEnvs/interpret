// Shared helpers for the libebm fuzz harnesses: build a VALID shared dataset through the public
// Measure*/Fill* API (the contract CreateBooster/CreateInteractionDetector document: they trust a
// Fill*-built dataset and do not call CheckDataSet themselves).
#ifndef EBM_FUZZ_COMMON_HPP
#define EBM_FUZZ_COMMON_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "libebm.h"

struct FuzzFeature {
   IntEbm countBins;
   BoolEbm isMissing;
   BoolEbm isUnseen;
   BoolEbm isNominal;
   std::vector<IntEbm> bins;
};

struct FuzzDataSet {
   std::vector<FuzzFeature> features;
   IntEbm countSamples = 0;
   IntEbm countClasses = 0; // Task_Regression (-2) for regression
   bool hasWeights = false;
   std::vector<double> weights;
   std::vector<IntEbm> classTargets;
   std::vector<double> regTargets;
   std::vector<uint64_t> storage; // 8-byte aligned dataset bytes
   IntEbm countBytes = 0;

   const void* data() const { return storage.data(); }
   IntEbm scoresPerSample() const {
      return countClasses > 2 ? countClasses : 1;
   }
};

// Returns false when the fuzzer-chosen description is rejected by the library's own Measure*/Fill*.
static bool BuildDataSet(FuzzedDataProvider& fdp, FuzzDataSet& ds, size_t maxFeatures) {
   ds.countSamples = fdp.ConsumeIntegralInRange<IntEbm>(0, 48);
   const size_t cFeatures = fdp.ConsumeIntegralInRange<size_t>(1, maxFeatures);
   const bool regression = fdp.ConsumeBool();
   ds.countClasses = regression ? Task_Regression : fdp.ConsumeIntegralInRange<IntEbm>(1, 5);
   ds.hasWeights = fdp.ConsumeBool();

   for(size_t i = 0; i < cFeatures; ++i) {
      FuzzFeature f;
      f.countBins = fdp.ConsumeIntegralInRange<IntEbm>(0 == ds.countSamples ? 0 : 1, 9);
      f.isMissing = fdp.ConsumeBool() ? EBM_TRUE : EBM_FALSE;
      f.isUnseen = fdp.ConsumeBool() ? EBM_TRUE : EBM_FALSE;
      f.isNominal = fdp.ConsumeBool() ? EBM_TRUE : EBM_FALSE;
      for(IntEbm s = 0; s < ds.countSamples; ++s) {
         f.bins.push_back(fdp.ConsumeIntegralInRange<IntEbm>(0, f.countBins - 1));
      }
      ds.features.push_back(f);
   }
   if(ds.hasWeights) {
      for(IntEbm s = 0; s < ds.countSamples; ++s) {
         ds.weights.push_back(fdp.ConsumeBool() ? fdp.ConsumeFloatingPoint<double>() :
                                                  fdp.ConsumeFloatingPointInRange<double>(0.0, 16.0));
      }
   }
   for(IntEbm s = 0; s < ds.countSamples; ++s) {
      if(regression) {
         ds.regTargets.push_back(fdp.ConsumeBool() ? fdp.ConsumeFloatingPoint<double>() :
                                                     fdp.ConsumeFloatingPointInRange<double>(-100.0, 100.0));
      } else {
         ds.classTargets.push_back(fdp.ConsumeIntegralInRange<IntEbm>(0, ds.countClasses - 1));
      }
   }

   IntEbm size = MeasureDataSetHeader(static_cast<IntEbm>(cFeatures), ds.hasWeights ? 1 : 0, 1);
   if(size < 0)
      return false;
   for(const FuzzFeature& f : ds.features) {
      const IntEbm c = MeasureFeature(f.countBins, f.isMissing, f.isUnseen, f.isNominal, ds.countSamples,
            f.bins.empty() ? nullptr : f.bins.data());
      if(c < 0)
         return false;
      size += c;
   }
   if(ds.hasWeights) {
      const IntEbm c = MeasureWeight(ds.countSamples, ds.weights.empty() ? nullptr : ds.weights.data());
      if(c < 0)
         return false;
      size += c;
   }
   {
      const IntEbm c = regression ?
            MeasureRegressionTarget(ds.countSamples, ds.regTargets.empty() ? nullptr : ds.regTargets.data()) :
            MeasureClassificationTarget(
                  ds.countClasses, ds.countSamples, ds.classTargets.empty() ? nullptr : ds.classTargets.data());
      if(c < 0)
         return false;
      size += c;
   }
   ds.countBytes = size;
   ds.storage.assign(static_cast<size_t>((size + 7) / 8), 0);
   void* mem = ds.storage.data();
   if(Error_None != FillDataSetHeader(static_cast<IntEbm>(cFeatures), ds.hasWeights ? 1 : 0, 1, size, mem))
      return false;
   for(const FuzzFeature& f : ds.features) {
      if(Error_None !=
            FillFeature(f.countBins, f.isMissing, f.isUnseen, f.isNominal, ds.countSamples,
                  f.bins.empty() ? nullptr : f.bins.data(), size, mem))
         return false;
   }
   if(ds.hasWeights &&
         Error_None != FillWeight(ds.countSamples, ds.weights.empty() ? nullptr : ds.weights.data(), size, mem))
      return false;
   const ErrorEbm err = regression ?
         FillRegressionTarget(ds.countSamples, ds.regTargets.empty() ? nullptr : ds.regTargets.data(), size, mem) :
         FillClassificationTarget(ds.countClasses, ds.countSamples,
               ds.classTargets.empty() ? nullptr : ds.classTargets.data(), size, mem);
   return Error_None == err;
}

static const char* PickObjective(FuzzedDataProvider& fdp, bool regression) {
   static const char* const kReg[] = {"rmse", "rmse_log", "poisson", "tweedie:variance_power=1.5", "gamma",
         "pseudo_huber:delta=1", "pseudo_huber:delta=0.5", "tweedie:variance_power=1.1", "quantile:alpha=0.3",
         "survival_cox", "example"};
   static const char* const kCls[] = {"log_loss", "log_loss:", "log_loss"};
   if(regression)
      return kReg[fdp.ConsumeIntegralInRange<size_t>(0, sizeof(kReg) / sizeof(kReg[0]) - 1)];
   return kCls[fdp.ConsumeIntegralInRange<size_t>(0, sizeof(kCls) / sizeof(kCls[0]) - 1)];
}

// bag: one BagEbm per sample (+N train, -N validation, 0 excluded); returns the count of non-zero entries.
static size_t BuildBag(FuzzedDataProvider& fdp, IntEbm countSamples, std::vector<BagEbm>& bag) {
   size_t nonZero = 0;
   for(IntEbm s = 0; s < countSamples; ++s) {
      const BagEbm b = fdp.ConsumeIntegralInRange<BagEbm>(-2, 3);
      bag.push_back(b);
      if(0 != b)
         ++nonZero;
   }
   return nonZero;
}

#endif
