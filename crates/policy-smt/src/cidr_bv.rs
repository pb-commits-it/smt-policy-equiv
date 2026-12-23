use policy_ir::CidrBlock;

/// Emit a decidable QF_BV constraint asserting `<var> in cidr`.
/// Uses `(_ extract 127 lo)` for nibble-aligned masks and `bvand` for arbitrary prefix lengths.
pub fn emit_cidr_constraint(var: &str, cidr: CidrBlock) -> String {
    match cidr.prefix_len {
        0 => "true".to_string(),
        128 => format!("(= {var} #x{:032x})", cidr.network),
        p if p % 4 == 0 => {
            let lo = 128 - p;
            let shifted = cidr.network >> lo;
            let hex_digits = (p / 4) as usize;
            format!("(= ((_ extract 127 {lo}) {var}) #x{shifted:0hex_digits$x})")
        }
        p => {
            let mask = CidrBlock::mask(p);
            format!("(= (bvand {var} #x{mask:032x}) #x{:032x})", cidr.network)
        }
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
