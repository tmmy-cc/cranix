//! Surface syntax tree produced by the parser.

use crate::value::Sym;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Pos {
    pub file: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Impl,
    Update,
    Concat,
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Debug, Clone)]
pub enum StrPart {
    Lit(String),
    Interp(Box<Ast>),
}

#[derive(Debug, Clone)]
pub enum AttrName {
    Static(Sym),
    Dynamic(Box<Ast>),
}

#[derive(Debug, Clone)]
pub enum Binding {
    Attr(Vec<AttrName>, Ast, Pos),
    Inherit(Option<Ast>, Vec<(Sym, Pos)>),
}

// The larger variants of `Ast` keep their parts in a node of their own, so
// that `Ast` stays at 32 bytes: the tree of a big file has a node for every
// variable and operator, and each pays for the largest variant.

#[derive(Debug, Clone)]
pub struct SelectNode {
    pub expr: Ast,
    pub path: Box<[AttrName]>,
    pub default: Option<Ast>,
}

#[derive(Debug, Clone)]
pub struct LambdaNode {
    pub arg: Option<Sym>,
    pub formals: Option<Box<Formals>>,
    pub body: Ast,
}

#[derive(Debug, Clone)]
pub struct AppNode {
    pub fun: Ast,
    pub args: Box<[Ast]>,
}

#[derive(Debug, Clone)]
pub struct LetNode {
    pub bindings: Box<[Binding]>,
    pub body: Ast,
}

#[derive(Debug, Clone)]
pub struct IfNode {
    pub cond: Ast,
    pub then: Ast,
    pub otherwise: Ast,
}

#[derive(Debug, Clone)]
pub struct Formals {
    pub entries: Vec<(Sym, Option<Ast>)>,
    pub ellipsis: bool,
    /// Where each argument is named, in the order of `entries`.
    pub positions: Vec<Pos>,
}

#[derive(Debug, Clone)]
pub enum Ast {
    Int(i64),
    Float(f64),
    Str(Box<[StrPart]>, Pos),
    /// Absolute, canonical path literal.
    Path(String),
    /// Path literal with interpolations; the first part is the absolute
    /// prefix.
    PathInterp(Box<[StrPart]>, Pos),
    SearchPath(Box<str>, Pos),
    Var(Sym, Pos),
    CurPos(Pos),
    Select(Box<SelectNode>, Pos),
    HasAttr(Box<Ast>, Box<[AttrName]>),
    Attrs {
        rec: bool,
        bindings: Box<[Binding]>,
        pos: Pos,
    },
    List(Vec<Ast>),
    Lambda(Box<LambdaNode>, Pos),
    App(Box<AppNode>, Pos),
    Let(Box<LetNode>, Pos),
    LegacyLet(Box<[Binding]>, Pos),
    With(Box<Ast>, Box<Ast>, Pos),
    If(Box<IfNode>, Pos),
    Assert(Box<Ast>, Box<Ast>, Pos),
    /// The operator with its position, for `+` that of the right operand, and
    /// the offset of the left operand, for others that of the operator.
    BinOp(BinOp, Box<Ast>, Box<Ast>, Pos, u32),
    Not(Box<Ast>, Pos),
    Neg(Box<Ast>, Pos),
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_syntax_tree_nodes_stay_small() {
        // The tree of a large file has a node per variable and operator.
        assert_eq!(std::mem::size_of::<super::Ast>(), 32);
        assert_eq!(std::mem::size_of::<super::Binding>(), 64);
    }
}
