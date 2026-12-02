function first(value) { return second(value); }
function second(value) { return first(value); }
first('fixture');
throw new Error('Static fixture must never execute');
