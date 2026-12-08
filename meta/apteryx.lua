---@meta apteryx

---Lua bindings for the Apteryx configuration database client library.
---
---This file only describes the API to the Lua language server. It is not
---loaded at run time. The module is implemented in lua.c.
---
---Callbacks run on the Lua state that registered them, so they only run
---while that state is inside `process()` or `mainloop()`.
---@class apteryx
local apteryx = {}

---A tree as nested tables. Leaf values are strings and branches are tables.
---@alias apteryx.tree table<string, string|apteryx.tree>

---Scalar values accepted by `set()` and `set_tree()`. Booleans are stored as
---"1" and "0". Other values are converted with `tostring()`.
---@alias apteryx.value string|number|boolean

---Enable or disable debug output from the library.
---@param enable boolean
function apteryx.debug(enable) end

---Set the value of a path.
---A nil or omitted value deletes the path.
---@param path string
---@param value? apteryx.value
---@return boolean ok
function apteryx.set(path, value) end

---Get the value of a path.
---@param path string
---@return string? value nil when the path has no value
function apteryx.get(path) end

---List the full paths of the children one level below a path.
---@param path string
---@return string[] paths
function apteryx.search(path) end

---List the paths matching a wildcard path that hold the given value.
---@param path string path that may end in `*` or contain `*` elements
---@param value string
---@return string[] paths
function apteryx.find(path, value) end

---Delete a path and everything below it.
---@param path string
---@return boolean ok
function apteryx.prune(path) end

---Set many values below a root path in one operation.
---Nested tables become branches. Entries that are nil, and branches that
---contain no values, are ignored. If the table contains no values at all,
---nothing is set and the table argument is returned in place of a boolean.
---@param path string root path
---@param tree apteryx.tree
---@return boolean ok
function apteryx.set_tree(path, tree) end

---Get everything below a path as a nested table.
---The keys are relative to the path. The table is empty when nothing exists.
---@param path string
---@return apteryx.tree tree
function apteryx.get_tree(path) end

---Get the values selected by a query.
---A table query is a tree of paths where each leaf is an empty table, for
---example `{ test = { t = { a = {}, b = { c = {} } } } }`. A string query uses
---the Apteryx query syntax, for example `"test/t(a;b(c))"`. An invalid query
---string or an empty table raises a Lua error.
---@param query apteryx.tree|string
---@return apteryx.tree tree
function apteryx.query(query) end

---Get the last time a path was changed.
---@param path string
---@return integer timestamp monotonic time of the last change, 0 if the path
---does not exist
function apteryx.timestamp(path) end

---Provide the search results for a path.
---@param path string
---@param cb fun(path: string): string[] returns the full paths to report
---@return boolean ok
function apteryx.index(path, cb) end

---Remove an indexer. The callback must be the one passed to `index()`.
---@param path string
---@param cb fun(path: string): string[]
---@return boolean ok
function apteryx.unindex(path, cb) end

---Call a function whenever a value below a path changes.
---The value is nil when the path was deleted.
---@param path string
---@param cb fun(path: string, value: string?)
---@return boolean ok
function apteryx.watch(path, cb) end

---Call a function with all of the changes below a path in one table.
---@param path string
---@param cb fun(tree: apteryx.tree)
---@param timeout_ms? integer delay in milliseconds used to gather changes
---@return boolean ok
function apteryx.watch_tree(path, cb, timeout_ms) end

---Remove a watcher. The callback must be the one passed to `watch()` or
---`watch_tree()`.
---@param path string
---@param cb function
---@return boolean ok
function apteryx.unwatch(path, cb) end

---Call a function to refresh the values below a path before they are read.
---The callback returns the time in microseconds until it needs to be called
---again for that path.
---@param path string
---@param cb fun(path: string): integer?
---@return boolean ok
function apteryx.refresh(path, cb) end

---Remove a refresher. The callback must be the one passed to `refresh()`.
---@param path string
---@param cb fun(path: string): integer?
---@return boolean ok
function apteryx.unrefresh(path, cb) end

---Call a function to validate a new value before it is set.
---The callback returns 0 to accept the value or a negative number to
---reject it.
---@param path string
---@param cb fun(path: string, value: string?): integer
---@return boolean ok
function apteryx.validate(path, cb) end

---Remove a validator. The callback must be the one passed to `validate()`.
---@param path string
---@param cb fun(path: string, value: string?): integer
---@return boolean ok
function apteryx.unvalidate(path, cb) end

---Call a function to supply the value of a path when it is read.
---The returned value is converted in the same way as for `set()`. A nil
---return provides no value.
---@param path string
---@param cb fun(path: string): apteryx.value?
---@return boolean ok
function apteryx.provide(path, cb) end

---Remove a provider. The callback must be the one passed to `provide()`.
---@param path string
---@param cb fun(path: string): apteryx.value?
---@return boolean ok
function apteryx.unprovide(path, cb) end

---Run any pending callbacks for this Lua state.
---@param poll? boolean true (the default) to handle callbacks from this
---call and disable multi-threaded callbacks
---@return integer fd file descriptor that becomes readable when there is
---more work to process, or a negative number on failure
function apteryx.process(poll) end

---Run callbacks until the process is told to stop. Raises a Lua error if
---polling for callbacks fails.
---@param catch_signals? boolean true to stop on SIGTERM and SIGINT
function apteryx.mainloop(catch_signals) end

---Release the lock that this Lua state holds on itself so that callbacks can
---run from other threads.
---@return boolean ok always true
function apteryx.run() end

return apteryx
