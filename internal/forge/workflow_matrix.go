package forge

import (
	"cmp"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// A matrix job reports one check per leg, and the name of each check is what a required context
// has to match exactly. The rules below expand a literal matrix the way the workflow syntax
// reference states (jobs.<job_id>.strategy.matrix, .include, .exclude) and name each leg the way
// GitHub reports it; every shape whose legs or names only a workflow run knows is refused with
// that shape named, because a required context no run reports leaves every pull request
// "expected" forever (#324).
const (
	// maxMatrixLegs is GitHub's documented ceiling on the jobs one matrix generates in a
	// workflow run. A matrix beyond it is refused rather than truncated.
	maxMatrixLegs = 256
	// maxMatrixProduct bounds the axis combinations built before exclude narrows them (HISS-02).
	maxMatrixProduct = 4096
	// maxMatrixKeys bounds the variables of one matrix, include or exclude entry, or leg.
	maxMatrixKeys = 64
	// maxNameExpressions bounds the ${{ }} expressions evaluated in one job name.
	maxNameExpressions = 16
	// maxAliasHops bounds the YAML aliases followed to reach one anchored node (resolveAlias).
	maxAliasHops = 8
	// yamlMergeTag is the tag a YAML reader gives the unquoted merge key `<<`.
	yamlMergeTag      = "!!merge"
	matrixIncludeKey  = "include"
	matrixExcludeKey  = "exclude"
	matrixContextName = "matrix."
	expressionOpen    = "${{"
	expressionClose   = "}}"
)

// matrixValue is one matrix variable's value as a job name renders it. unknown is empty for a
// value that renders as its text; otherwise it says why the file alone cannot tell what the value
// renders as (newMatrixValue), and runtime that the value holds an expression.
type matrixValue struct {
	text    string
	unknown string
	runtime bool
}

// matrixCell is one matrix variable, keyed as the workflow spells it.
type matrixCell struct {
	key   string
	value matrixValue
}

// matrixLeg is one job a matrix expands into.
//
// base holds the variables GitHub appends to a job name that holds no expression, in the order it
// appends them: the axis values of a combination of the axes, or every variable of a leg an
// include entry added. added holds the variables an include entry merged into a combination of
// the axes, which GitHub does not append: axis `name: [a]` with include `{name: a, os: x}` reports
// `build (a)`.
type matrixLeg struct {
	base  []matrixCell
	added []matrixCell
}

// matrixAxis is one literal axis: a variable and its values in declaration order.
type matrixAxis struct {
	key    string
	values []matrixValue
}

// matrixSpec is a literal matrix: its axes in declaration order and its include and exclude
// entries in list order.
type matrixSpec struct {
	axes    []matrixAxis
	include [][]matrixCell
	exclude [][]matrixCell
}

// lookup returns the leg's value of key, matched without regard to case as GitHub matches matrix
// variable names, and false when the leg has no such variable.
func (leg matrixLeg) lookup(key string) (matrixValue, bool) {
	if index := cellIndex(leg.base, key); index >= 0 {
		return leg.base[index].value, true
	}
	if index := cellIndex(leg.added, key); index >= 0 {
		return leg.added[index].value, true
	}
	return matrixValue{}, false
}

// cellIndex returns the position of key in cells, compared without regard to case, or -1.
func cellIndex(cells []matrixCell, key string) int {
	for i := 0; i < len(cells) && i < maxMatrixKeys; i++ {
		if strings.EqualFold(cells[i].key, key) {
			return i
		}
	}
	return -1
}

// matrixJobContexts returns the context of every leg of a matrix job, each once, in leg order:
// name is the job's name, or its id when it has none (legContext). Legs whose names coincide,
// such as the legs of `Build (${{ matrix.os }})` that differ only in another axis, report checks
// of one name, which a required context names once; the ruleset refuses a context listed twice
// (validateRulesetInputs).
func matrixJobContexts(id, name string, matrix *yaml.Node) ([]string, error) {
	legs, err := expandMatrix(matrix)
	if err != nil {
		return nil, fmt.Errorf("job %q: %w; a required check context that no run reports blocks the branch permanently", id, err)
	}
	contexts := make([]string, 0, len(legs))
	seen := make(map[string]bool, len(legs))
	for i := 0; i < len(legs) && i < maxMatrixLegs; i++ {
		reported, err := legContext(name, legs[i])
		if err != nil {
			return nil, unshownName{fmt.Errorf("job %q: leg %d leaves %q unresolved: %w; a required check context that no run reports blocks the branch permanently", id, i, name, err)}
		}
		if !seen[reported] {
			seen[reported] = true
			contexts = append(contexts, reported)
		}
	}
	return contexts, nil
}

// expandMatrix returns the legs a literal matrix runs: every combination of the axes, the first
// axis varying slowest, less each one an exclude entry partially matches; then each include
// entry is merged into every such combination none of whose axis values it would overwrite, and
// becomes a leg of its own when it fits none. An include entry never merges into a leg an earlier
// entry added, and a matrix of include entries alone runs one leg per entry.
func expandMatrix(node *yaml.Node) ([]matrixLeg, error) {
	spec, err := parseMatrix(node)
	if err != nil {
		return nil, err
	}
	legs, err := axisCombinations(spec.axes)
	if err != nil {
		return nil, err
	}
	if legs, err = excludeLegs(legs, spec.exclude); err != nil {
		return nil, err
	}
	// Include only adds legs, so a count already past the ceiling is refused before the merge.
	if len(legs) <= maxMatrixLegs {
		if legs, err = includeLegs(legs, spec.include); err != nil {
			return nil, err
		}
	}
	if len(legs) == 0 {
		return nil, errors.New("strategy.matrix yields no leg")
	}
	if len(legs) > maxMatrixLegs {
		return nil, fmt.Errorf("matrix exceeds %d legs", maxMatrixLegs)
	}
	return legs, nil
}

// parseMatrix reads a strategy.matrix mapping. A matrix, axis, include or exclude list, or entry
// that is one expression is evaluated only when the workflow runs, so it is refused with that
// shape named (shapeError). That refusal is returned only after the rest of the matrix was read,
// so a shape GitHub rejects is reported instead, wherever it stands. An alias anywhere in the
// matrix stands for the node its anchor marks (resolveAlias).
func parseMatrix(node *yaml.Node) (matrixSpec, error) {
	matrix, err := resolveAlias(node)
	if err != nil {
		return matrixSpec{}, fmt.Errorf("strategy.matrix: %w", err)
	}
	if matrix.Kind != yaml.MappingNode {
		return matrixSpec{}, shapeError(matrix, "strategy.matrix", "a mapping of axes")
	}
	if len(matrix.Content) > 2*maxMatrixKeys {
		return matrixSpec{}, fmt.Errorf("strategy.matrix exceeds %d variables", maxMatrixKeys)
	}
	var spec matrixSpec
	var unshown error
	for i := 0; i+1 < len(matrix.Content) && i < 2*maxMatrixKeys; i += 2 {
		key, err := matrixKey("strategy.matrix", matrix.Content[i])
		if err != nil {
			return matrixSpec{}, err
		}
		err = spec.add(key, matrix.Content[i+1])
		if err != nil && !isUnshownName(err) {
			return matrixSpec{}, err
		}
		unshown = cmp.Or(unshown, err)
	}
	if err := declaredExcludes(spec.axes, spec.exclude); err != nil {
		return matrixSpec{}, err
	}
	return spec, unshown
}

// declaredExcludes refuses an exclude entry naming a variable no axis declares, as GitHub refuses
// the workflow ("Matrix exclude key ... does not match any key within the matrix").
func declaredExcludes(axes []matrixAxis, exclude [][]matrixCell) error {
	for i := 0; i < len(exclude) && i < maxMatrixLegs; i++ {
		for j := 0; j < len(exclude[i]) && j < maxMatrixKeys; j++ {
			if !declaresAxis(axes, exclude[i][j].key) {
				return fmt.Errorf("strategy.matrix.exclude entry %d names %q, which no axis declares", i, exclude[i][j].key)
			}
		}
	}
	return nil
}

// shapeError refuses a matrix node that is not the kind GitHub needs at where. An expression gets
// its kind only when the workflow runs, so that refusal is one of an unnamed job (unshownName).
func shapeError(node *yaml.Node, where, want string) error {
	err := fmt.Errorf("%s is %s, not %s", where, matrixShape(node), want)
	if node.Kind == yaml.ScalarNode && strings.Contains(node.Value, expressionOpen) {
		return unshownName{err}
	}
	return err
}

// resolveAlias returns the node an alias names, following at most maxAliasHops aliases in a loop
// (HISS-01); any other node is returned as it is. GitHub Actions reads YAML anchors and aliases
// in a workflow, so an alias stands for its anchored node wherever a matrix holds one.
func resolveAlias(node *yaml.Node) (*yaml.Node, error) {
	for hop := 0; hop <= maxAliasHops; hop++ {
		if node == nil {
			return nil, errors.New("a YAML alias names no anchored node")
		}
		if node.Kind != yaml.AliasNode {
			return node, nil
		}
		node = node.Alias
	}
	return nil, fmt.Errorf("a YAML alias chain exceeds %d hops", maxAliasHops)
}

// matrixKey returns the variable name one key of a matrix mapping spells; where names the
// mapping. GitHub Actions reads anchors and aliases but not the merge key `<<`, so a workflow
// that merges one into a matrix does not run, and the key is refused here.
func matrixKey(where string, node *yaml.Node) (string, error) {
	key, err := resolveAlias(node)
	if err != nil {
		return "", fmt.Errorf("%s key: %w", where, err)
	}
	if key.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("%s has a key that is %s, not a variable name", where, matrixShape(key))
	}
	if key.ShortTag() == yamlMergeTag {
		return "", fmt.Errorf("%s uses the YAML merge key <<, which GitHub Actions does not support", where)
	}
	return key.Value, nil
}

// add reads one strategy.matrix entry: the include or exclude list, or an axis.
func (spec *matrixSpec) add(key string, value *yaml.Node) error {
	var err error
	switch key {
	case matrixIncludeKey:
		spec.include, err = parseMatrixEntries(key, value)
	case matrixExcludeKey:
		spec.exclude, err = parseMatrixEntries(key, value)
	default:
		var axis matrixAxis
		axis, err = parseMatrixAxis(key, value)
		spec.axes = append(spec.axes, axis)
	}
	return err
}

// parseMatrixAxis reads one axis, a non-empty list of values.
func parseMatrixAxis(key string, node *yaml.Node) (matrixAxis, error) {
	list, err := resolveAlias(node)
	if err != nil {
		return matrixAxis{}, fmt.Errorf("matrix axis %q: %w", key, err)
	}
	if list.Kind != yaml.SequenceNode {
		// The axis stays declared, so an exclude entry may name it.
		return matrixAxis{key: key}, shapeError(list, fmt.Sprintf("matrix axis %q", key), "a list")
	}
	if len(list.Content) == 0 {
		return matrixAxis{}, fmt.Errorf("matrix axis %q has no values", key)
	}
	if len(list.Content) > maxMatrixProduct {
		return matrixAxis{}, fmt.Errorf("matrix axis %q exceeds %d values", key, maxMatrixProduct)
	}
	axis := matrixAxis{key: key, values: make([]matrixValue, 0, len(list.Content))}
	for i := 0; i < len(list.Content) && i < maxMatrixProduct; i++ {
		axis.values = append(axis.values, newMatrixValue(list.Content[i]))
	}
	return axis, nil
}

// parseMatrixEntries reads the include or exclude list: a list of variable mappings.
func parseMatrixEntries(key string, node *yaml.Node) ([][]matrixCell, error) {
	list, err := resolveAlias(node)
	if err != nil {
		return nil, fmt.Errorf("strategy.matrix.%s: %w", key, err)
	}
	if list.Kind != yaml.SequenceNode {
		return nil, shapeError(list, "strategy.matrix."+key, "a list")
	}
	if len(list.Content) > maxMatrixLegs {
		return nil, fmt.Errorf("strategy.matrix.%s exceeds %d entries", key, maxMatrixLegs)
	}
	entries := make([][]matrixCell, 0, len(list.Content))
	var unshown error
	for i := 0; i < len(list.Content) && i < maxMatrixLegs; i++ {
		cells, err := parseMatrixEntry(fmt.Sprintf("strategy.matrix.%s entry %d", key, i), list.Content[i])
		if err != nil && !isUnshownName(err) {
			return nil, err
		}
		unshown = cmp.Or(unshown, err)
		entries = append(entries, cells)
	}
	return entries, unshown
}

// parseMatrixEntry reads one include or exclude entry, a mapping of variables; where names it.
func parseMatrixEntry(where string, node *yaml.Node) ([]matrixCell, error) {
	entry, err := resolveAlias(node)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if entry.Kind != yaml.MappingNode {
		return nil, shapeError(entry, where, "a mapping")
	}
	if len(entry.Content) > 2*maxMatrixKeys {
		return nil, fmt.Errorf("%s exceeds %d variables", where, maxMatrixKeys)
	}
	cells := make([]matrixCell, 0, len(entry.Content)/2)
	for j := 0; j+1 < len(entry.Content) && j < 2*maxMatrixKeys; j += 2 {
		key, err := matrixKey(where, entry.Content[j])
		if err != nil {
			return nil, err
		}
		cells = append(cells, matrixCell{key: key, value: newMatrixValue(entry.Content[j+1])})
	}
	return cells, nil
}

// matrixShape names a matrix node by its shape, so a refusal says what it met: an expression is
// evaluated only when the workflow runs. Callers resolve aliases first (resolveAlias).
func matrixShape(node *yaml.Node) string {
	switch {
	case node.Kind == yaml.ScalarNode && strings.Contains(node.Value, expressionOpen):
		return fmt.Sprintf("the expression %q (only a workflow run knows its value)", node.Value)
	case node.Kind == yaml.ScalarNode && node.ShortTag() == "!!null":
		return "null"
	case node.Kind == yaml.ScalarNode:
		return fmt.Sprintf("the scalar %q", node.Value)
	case node.Kind == yaml.MappingNode:
		return "a mapping"
	case node.Kind == yaml.SequenceNode:
		return "a list"
	case node.Kind == yaml.AliasNode:
		return "an unresolved YAML alias"
	default:
		return "an empty node"
	}
}

// newMatrixValue records one matrix value as a job name renders it: a string as written, and an
// integer, boolean or decimal whose YAML spelling is the text its value formats as; an alias
// stands for its anchored value. Anything else is unknown, with the reason: an expression, a
// mapping, list or null, or a number spelled otherwise than it formats (3.10 is the number 3.1 to
// a YAML reader), which quoting settles.
func newMatrixValue(alias *yaml.Node) matrixValue {
	node, err := resolveAlias(alias)
	if err != nil {
		return matrixValue{unknown: "cannot be read: " + err.Error()}
	}
	if node.Kind != yaml.ScalarNode || strings.Contains(node.Value, expressionOpen) || node.ShortTag() == "!!null" {
		return matrixValue{unknown: "is " + matrixShape(node), runtime: holdsExpression(node)}
	}
	if !canonicalScalar(node) {
		return matrixValue{unknown: fmt.Sprintf("is the %s %s, spelled otherwise than its value formats; quote it", node.ShortTag(), node.Value)}
	}
	return matrixValue{text: node.Value}
}

// canonicalScalar reports whether a scalar renders as it is spelled: any string, and an integer,
// boolean or decimal spelled the way its value formats.
func canonicalScalar(node *yaml.Node) bool {
	switch node.ShortTag() {
	case "!!str":
		return true
	case "!!int":
		value, err := strconv.ParseInt(node.Value, 10, 64)
		return err == nil && strconv.FormatInt(value, 10) == node.Value
	case "!!bool":
		return node.Value == "true" || node.Value == "false"
	case "!!float":
		value, err := strconv.ParseFloat(node.Value, 64)
		return err == nil && strconv.FormatFloat(value, 'f', -1, 64) == node.Value
	default:
		return false
	}
}

// axisCombinations returns every combination of the axes, the first axis varying slowest, or no
// leg for a matrix without axes. The count is bounded before any leg is built.
func axisCombinations(axes []matrixAxis) ([]matrixLeg, error) {
	if len(axes) == 0 {
		return nil, nil
	}
	total := 1
	for i := 0; i < len(axes) && i < maxMatrixKeys; i++ {
		total *= len(axes[i].values)
		if total > maxMatrixProduct {
			return nil, fmt.Errorf("matrix axes combine into more than %d legs", maxMatrixProduct)
		}
	}
	legs := make([]matrixLeg, 0, total)
	for index := 0; index < total && index < maxMatrixProduct; index++ {
		cells := make([]matrixCell, len(axes))
		remainder := index
		for i := len(axes) - 1; i >= 0 && i < maxMatrixKeys; i-- {
			size := len(axes[i].values)
			cells[i] = matrixCell{key: axes[i].key, value: axes[i].values[remainder%size]}
			remainder /= size
		}
		legs = append(legs, matrixLeg{base: cells})
	}
	return legs, nil
}

// excludeLegs drops every combination an exclude entry partially matches (entryMatches).
func excludeLegs(legs []matrixLeg, exclude [][]matrixCell) ([]matrixLeg, error) {
	kept := make([]matrixLeg, 0, len(legs))
	for i := 0; i < len(legs) && i < maxMatrixProduct; i++ {
		excluded, err := matchesAnyEntry(legs[i].base, exclude)
		if err != nil {
			return nil, fmt.Errorf("strategy.matrix.exclude: %w", err)
		}
		if !excluded {
			kept = append(kept, legs[i])
		}
	}
	return kept, nil
}

// declaresAxis reports whether an axis of the matrix is the variable key, compared without regard
// to case.
func declaresAxis(axes []matrixAxis, key string) bool {
	for i := 0; i < len(axes) && i < maxMatrixKeys; i++ {
		if strings.EqualFold(axes[i].key, key) {
			return true
		}
	}
	return false
}

// matchesAnyEntry reports whether any entry matches base (entryMatches).
func matchesAnyEntry(base []matrixCell, entries [][]matrixCell) (bool, error) {
	for i := 0; i < len(entries) && i < maxMatrixLegs; i++ {
		matched, err := entryMatches(base, entries[i])
		if err != nil || matched {
			return matched, err
		}
	}
	return false, nil
}

// entryMatches reports whether every variable of entry that base holds has the same value there;
// a variable base lacks does not decide it. A comparison whose outcome the file cannot show
// (valuesEqual) is refused unless another variable already rules the match out.
func entryMatches(base, entry []matrixCell) (bool, error) {
	var undecided error
	for i := 0; i < len(entry) && i < maxMatrixKeys; i++ {
		index := cellIndex(base, entry[i].key)
		if index < 0 {
			continue
		}
		equal, err := valuesEqual(entry[i].key, base[index].value, entry[i].value)
		if err != nil {
			undecided = cmp.Or(undecided, err)
			continue
		}
		if !equal {
			return false, nil
		}
	}
	return undecided == nil, undecided
}

// valuesEqual compares two values of the matrix variable key. An unknown value, or two texts that
// differ only in case, cannot be compared from the file: which legs exist depends on the answer.
func valuesEqual(key string, left, right matrixValue) (bool, error) {
	for _, value := range [...]matrixValue{left, right} {
		if value.unknown == "" {
			continue
		}
		err := fmt.Errorf("matrix variable %q %s", key, value.unknown)
		if left.runtime || right.runtime {
			return false, unshownName{err}
		}
		return false, err
	}
	if left.text != right.text && strings.EqualFold(left.text, right.text) {
		return false, fmt.Errorf("matrix variable %q compares %q with %q, which differ only in case", key, left.text, right.text)
	}
	return left.text == right.text, nil
}

// includeLegs applies each include entry in order to the combinations of the axes (mergeInclude),
// appending the entry as a leg of its own when it fits none of them.
func includeLegs(legs []matrixLeg, include [][]matrixCell) ([]matrixLeg, error) {
	originals := len(legs)
	for i := 0; i < len(include) && i < maxMatrixLegs; i++ {
		fitted, err := mergeInclude(legs[:originals], include[i])
		if err != nil {
			return nil, fmt.Errorf("strategy.matrix.include entry %d: %w", i, err)
		}
		if !fitted {
			legs = append(legs, matrixLeg{base: include[i]})
		}
	}
	return legs, nil
}

// mergeInclude merges entry into every original leg none of whose axis values it overwrites, and
// reports whether it fit any. A variable the entry adds replaces what an earlier entry added.
func mergeInclude(originals []matrixLeg, entry []matrixCell) (bool, error) {
	fitted := false
	for i := 0; i < len(originals) && i < maxMatrixProduct; i++ {
		fits, err := entryMatches(originals[i].base, entry)
		if err != nil {
			return false, err
		}
		if !fits {
			continue
		}
		fitted = true
		if err := originals[i].addCells(entry); err != nil {
			return false, err
		}
	}
	return fitted, nil
}

// addCells sets each variable of entry the leg's axes do not hold, replacing one an earlier
// include entry added under the same name.
func (leg *matrixLeg) addCells(entry []matrixCell) error {
	for i := 0; i < len(entry) && i < maxMatrixKeys; i++ {
		if cellIndex(leg.base, entry[i].key) >= 0 {
			continue
		}
		if index := cellIndex(leg.added, entry[i].key); index >= 0 {
			leg.added[index].value = entry[i].value
			continue
		}
		if len(leg.added) >= maxMatrixKeys {
			return fmt.Errorf("a leg exceeds %d added variables", maxMatrixKeys)
		}
		leg.added = append(leg.added, entry[i])
	}
	return nil
}

// legContext returns the check context one leg of a matrix job reports under. A name holding an
// expression is evaluated against the leg and GitHub appends nothing to it; any other name, the
// job id included, gets the leg's base values appended (legSuffix). Either name must be one
// whose reported form the file shows (reportableName).
//
// GitHub drops the whitespace an empty value leaves at the end of an evaluated name: tokio's
// ci.yml job features, named `features exclude ${{ matrix.name }}` with an include entry whose
// name is "", reports its check run as `features exclude`. The evaluated name is trimmed at its
// end the same way before it is checked.
func legContext(name string, leg matrixLeg) (string, error) {
	if strings.Contains(name, expressionOpen) {
		evaluated, err := evaluateMatrixName(name, leg)
		if err != nil {
			return "", err
		}
		evaluated = strings.TrimRightFunc(evaluated, unicode.IsSpace)
		if err := reportableName(evaluated); err != nil {
			return "", err
		}
		return evaluated, nil
	}
	if err := reportableName(name); err != nil {
		return "", err
	}
	suffix, err := legSuffix(leg)
	if err != nil {
		return "", err
	}
	return name + " (" + suffix + ")", nil
}

// reportableName refuses a job name that is empty or begins or ends with whitespace, because the
// file cannot show which check name GitHub reports for it, and a guess that misses leaves the
// required context expected forever. An evaluated name reaches it already trimmed at its end
// (legContext), so what remains is an empty name, whitespace at the start
// (`${{ matrix.prefix }} Build` with an empty prefix reads ` Build`), or a constant name spelled
// with surrounding whitespace.
func reportableName(name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return fmt.Errorf("the name reads %q, and the file cannot show which check name GitHub reports for a name that is empty or begins or ends with whitespace", name)
	}
	return nil
}

// legSuffix joins the leg's base values with ", ", leaving empty ones out: GitHub reports the leg
// {os: windows-latest, features: ""} of job test as `test (windows-latest)`. A leg whose every
// value is empty has no suffix the file can show.
func legSuffix(leg matrixLeg) (string, error) {
	values := make([]string, 0, len(leg.base))
	for i := 0; i < len(leg.base) && i < maxMatrixKeys; i++ {
		cell := leg.base[i]
		if cell.value.unknown != "" {
			return "", fmt.Errorf("matrix variable %q %s, and GitHub appends it to the job name", cell.key, cell.value.unknown)
		}
		if cell.value.text != "" {
			values = append(values, cell.value.text)
		}
	}
	if len(values) == 0 {
		return "", errors.New("every matrix value the job name would carry is empty")
	}
	return strings.Join(values, ", "), nil
}

// evaluateMatrixName replaces each ${{ matrix.<variable> }} of name with the leg's value. Any
// other expression, a variable the leg lacks, or a value whose text is unknown is refused.
func evaluateMatrixName(name string, leg matrixLeg) (string, error) {
	var evaluated strings.Builder
	rest := name
	for i := 0; i <= maxNameExpressions; i++ {
		before, expression, found := strings.Cut(rest, expressionOpen)
		evaluated.WriteString(before)
		if !found {
			return evaluated.String(), nil
		}
		body, after, closed := strings.Cut(expression, expressionClose)
		if !closed {
			return "", errors.New("an expression is not closed")
		}
		value, err := matrixReference(body, leg)
		if err != nil {
			return "", err
		}
		evaluated.WriteString(value)
		rest = after
	}
	return "", fmt.Errorf("the name holds more than %d expressions", maxNameExpressions)
}

// matrixReference evaluates one expression body that is a bare matrix.<variable> reference.
func matrixReference(body string, leg matrixLeg) (string, error) {
	expression := strings.TrimSpace(body)
	if len(expression) <= len(matrixContextName) || !strings.EqualFold(expression[:len(matrixContextName)], matrixContextName) {
		return "", fmt.Errorf("expression %q is not a matrix variable, so only a workflow run knows its value", expression)
	}
	key := expression[len(matrixContextName):]
	if strings.ContainsFunc(key, func(r rune) bool { return !isMatrixKeyRune(r) }) {
		return "", fmt.Errorf("expression %q is not a bare matrix variable, so only a workflow run knows its value", expression)
	}
	value, held := leg.lookup(key)
	if !held {
		return "", fmt.Errorf("the leg has no matrix variable %q", key)
	}
	if value.unknown != "" {
		return "", fmt.Errorf("matrix variable %q %s", key, value.unknown)
	}
	return value.text, nil
}

// isMatrixKeyRune reports whether r may appear in a matrix variable name read by property
// dereference: letters, digits, '_' and '-' (matrix.python-version).
func isMatrixKeyRune(r rune) bool {
	return r == '_' || r == '-' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9')
}
