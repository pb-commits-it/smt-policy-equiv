use policy_ir::CidrBlock;

/// Emit one or two SMT-LIB 2.6 QF_BV conjuncts asserting `<var> in cidr`.
/// Splitting non-nibble-aligned CIDRs at the 4-bit boundary lets CSE share `/24` parents with `/25../27` subnets.
pub fn emit_cidr_conjuncts(var: &str, cidr: CidrBlock) -> Vec<String> {
    match cidr.prefix_len {
        0 => Vec::new(),
        128 => vec![format!("(= {var} #x{:032x})", cidr.network)],
        p if p % 4 == 0 => {
            let lo = 128 - p;
            let shifted = cidr.network >> lo;
            let hex_digits = (p / 4) as usize;
            vec![format!(
                "(= ((_ extract 127 {lo}) {var}) #x{shifted:0hex_digits$x})"
            )]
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
                out.push(format!(
                    "(= ((_ extract 127 {aligned_lo}) {var}) #x{top_shifted:0hex_digits$x})"
                ));
            }
            let low_mask = (1u128 << rem) - 1;
            let low_bits = (cidr.network >> lo) & low_mask;
            let hi = aligned_lo - 1;
            let rem_w = rem as usize;
            out.push(format!(
                "(= ((_ extract {hi} {lo}) {var}) #b{low_bits:0rem_w$b})"
            ));
            out
        }
    }
}

/// Emit a single SMT-LIB 2.6 QF_BV constraint asserting `<var> in cidr`.
pub fn emit_cidr_constraint(var: &str, cidr: CidrBlock) -> String {
    let mut parts = emit_cidr_conjuncts(var, cidr);
    match parts.len() {
        0 => "true".to_string(),
        1 => parts.pop().expect("one"),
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
