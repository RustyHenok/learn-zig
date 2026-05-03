pub fn sock_res(s_res: usize) isize {
    return @as(isize, @bitCast(s_res));
}