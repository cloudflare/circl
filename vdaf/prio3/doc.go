// Package prio3 implements Prio3, a set of Verifiable Distributed
// Aggregation Functions (VDAFs). It provides several concrete VDAFs
// described in draft-irtf-cfrg-vdaf [v14]:
//   - Count [github.com/linckode/circl/vdaf/prio3/count]
//   - Sum [github.com/linckode/circl/vdaf/prio3/sum]
//   - SumVec [github.com/linckode/circl/vdaf/prio3/sumvec]
//   - Histogram [github.com/linckode/circl/vdaf/prio3/mhcv]
//   - MultiHotCountVec [github.com/linckode/circl/vdaf/prio3/histogram]
//
// [v14]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-vdaf-14
package prio3
