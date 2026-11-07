// Registry: content files call registerTrack / registerLesson.
window.TRACKS = [];
window.LESSONS = [];
window.registerTrack = t => TRACKS.push(t);
window.registerLesson = l => LESSONS.push(l);
window.RESOURCES = [];
window.registerResources = r => RESOURCES.push(...r);
