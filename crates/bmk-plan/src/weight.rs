//! The weight of a transaction once signed, bounded from above before anything is signed.

use bitcoin::{Transaction, Weight};
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType};
use miniscript::Descriptor;

/// Whether spending an output of `d` puts a witness in the input (and so its txid is fixed by the
/// unsigned transaction).
pub(crate) fn is_segwit(d: &Descriptor<DefiniteDescriptorKey>) -> bool {
    !matches!(
        d.desc_type(),
        DescriptorType::Bare | DescriptorType::Sh | DescriptorType::Pkh | DescriptorType::ShSortedMulti
    )
}

/// An upper bound of the weight once signed: the unsigned transaction's weight, each input's
/// satisfaction bound (miniscript `max_weight_to_satisfy`, the growth of the input once satisfied),
/// and, when any input is segwit, the marker and the flag (2 weight units) and the witness item
/// count of every input (1 weight unit each, an empty witness included).
pub(crate) fn signed_weight(
    unsigned: &Transaction,
    satisfactions: impl Iterator<Item = Weight>,
    any_segwit: bool,
) -> Weight {
    let satisfied: Weight = satisfactions.fold(Weight::ZERO, |a, w| a + w);
    let witness_overhead = if any_segwit { Weight::from_wu(2 + unsigned.input.len() as u64) } else { Weight::ZERO };
    unsigned.weight() + satisfied + witness_overhead
}
