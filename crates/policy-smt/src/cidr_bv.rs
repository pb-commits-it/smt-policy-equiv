use policy_ir::CidrBlock;

/// Single SMT-LIB 2.6 bitvector conjunct, optionally negated to share complementary 1-bit extracts.
#[derive(Clone, Debug)]
pub struct BvConjunct {
    pub smt_expr: String,
    pub negated: bool,
}

/// Emit one or two SMT-LIB 2.6 QF_BV conjuncts asserting `<var> in cidr`.
/// Splitting non-nibble-aligned CIDRs at the 4-bit boundary lets CSE share `/24` parents with `/25../27`
/// subnets, and 1-bit remainders (`rem == 1`) normalize to `(bit == 0)` + optional negation.
pub fn emit_cidr_conjuncts(var: &str, cidr: CidrBlock) -> Vec<BvConjunct> {
    match cidr.prefix_len {
        0 => Vec::new(),
        128 => vec![BvConjunct {
            smt_expr: format!("(= {var} #x{:032x})", cidr.network),
            negated: false,
        }],
        p if p % 4 == 0 => {
            let lo = 128 - p;
            let shifted = cidr.network >> lo;
            let hex_digits = (p / 4) as usize;
            vec![BvConjunct {
                smt_expr: format!("(= ((_ extract 127 {lo}) {var}) #x{shifted:0hex_digits$x})"),
                negated: false,
            }]
        }
        p => {
            let rem = p % 4;
            let aligned = p - rem;
            let lo = 128 - p;
            let aligned_lo = 128 - aligned;
            let mut out = Vec::with_capacity(2);
            if aligned > 0 {
                let top_shifted = cidr.network >> aligned_lo;
                let hex_digits = (aligned / 4) as usize;
                out.push(BvConjunct {
                    smt_expr: format!(
                        "(= ((_ extract 127 {aligned_lo}) {var}) #x{top_shifted:0hex_digits$x})"
                    ),
                    negated: false,
                });
            }
            let low_mask = (1u128 << rem) - 1;
            let low_bits = (cidr.network >> lo) & low_mask;
            let hi = aligned_lo - 1;
            if rem == 1 {
                out.push(BvConjunct {
                    smt_expr: format!("(= ((_ extract {hi} {lo}) {var}) #b0)"),
                    negated: low_bits == 1,
                });
            } else {
                let rem_w = rem as usize;
                out.push(BvConjunct {
                    smt_expr: format!("(= ((_ extract {hi} {lo}) {var}) #b{low_bits:0rem_w$b})"),
                    negated: false,
                });
            }
            out
        }
    }
}

/// Emit a single SMT-LIB 2.6 QF_BV constraint asserting `<var> in cidr`.
pub fn emit_cidr_constraint(var: &str, cidr: CidrBlock) -> String {
    let parts: Vec<String> = emit_cidr_conjuncts(var, cidr)
        .into_iter()
        .map(|c| {
            if c.negated {
                format!("(not {})", c.smt_expr)
            } else {
                c.smt_expr
            }
        })
        .collect();
    match parts.len() {
        0 => "true".to_string(),
        1 => parts.into_iter().next().expect("one"),
        _ => format!("(and {})", parts.join(" ")),
    }
}

/// Emit a 16-bit unsigned bitvector port range check `min <= dst_port <= max`.
pub fn emit_port_range_constraint(var: &str, min: u16, max: u16) -> String {
    if min == 0 && max == u16::MAX {
        "true".to_string()
    } else if min == max {
        format!("(= {var} #x{min:04x})")
    } else if min == 0 {
        format!("(bvule {var} #x{max:04x})")
    } else if max == u16::MAX {
        format!("(bvuge {var} #x{min:04x})")
    } else {
        format!("(and (bvuge {var} #x{min:04x}) (bvule {var} #x{max:04x}))")
    }
}

/// Emit an 8-bit bitvector IP protocol equality check.
pub fn emit_proto_constraint(var: &str, proto: u8) -> String {
    format!("(= {var} #x{proto:02x})")
}
