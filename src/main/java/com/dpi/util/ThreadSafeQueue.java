package com.dpi.util;

import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe queue for producer-consumer patterns.
 * Used to pass packets between processing stages.
 * 
 * @param <T> Type of elements in the queue
 */
public class ThreadSafeQueue<T> {
    
    private final BlockingQueue<T> queue;
    private final int capacity;
    private final AtomicLong totalPushed;
    private final AtomicLong totalPopped;
    
    /**
     * Creates an unbounded queue.
     */
    public ThreadSafeQueue() {
        this(Integer.MAX_VALUE);
    }
    
    /**
     * Creates a bounded queue with the specified capacity.
     * 
     * @param capacity Maximum number of elements
     */
    public ThreadSafeQueue(int capacity) {
        this.capacity = capacity;
        this.queue = new LinkedBlockingQueue<>(capacity);
        this.totalPushed = new AtomicLong(0);
        this.totalPopped = new AtomicLong(0);
    }
    
    /**
     * Adds an element to the queue.
     * Blocks if the queue is full.
     * 
     * @param item Element to add
     * @throws InterruptedException if interrupted while waiting
     */
    public void push(T item) throws InterruptedException {
        queue.put(item);
        totalPushed.incrementAndGet();
    }
    
    /**
     * Tries to add an element without blocking.
     * 
     * @param item Element to add
     * @return true if added, false if queue is full
     */
    public boolean tryPush(T item) {
        boolean added = queue.offer(item);
        if (added) {
            totalPushed.incrementAndGet();
        }
        return added;
    }
    
    /**
     * Tries to add an element with a timeout.
     * 
     * @param item Element to add
     * @param timeout Maximum time to wait
     * @param unit Time unit
     * @return true if added, false if timed out
     */
    public boolean tryPush(T item, long timeout, TimeUnit unit) throws InterruptedException {
        boolean added = queue.offer(item, timeout, unit);
        if (added) {
            totalPushed.incrementAndGet();
        }
        return added;
    }
    
    /**
     * Removes and returns an element from the queue.
     * Blocks if the queue is empty.
     * 
     * @return The removed element
     * @throws InterruptedException if interrupted while waiting
     */
    public T pop() throws InterruptedException {
        T item = queue.take();
        totalPopped.incrementAndGet();
        return item;
    }
    
    /**
     * Tries to remove an element without blocking.
     * 
     * @return The removed element, or null if queue is empty
     */
    public T tryPop() {
        T item = queue.poll();
        if (item != null) {
            totalPopped.incrementAndGet();
        }
        return item;
    }
    
    /**
     * Tries to remove an element with a timeout.
     * 
     * @param timeout Maximum time to wait
     * @param unit Time unit
     * @return The removed element, or null if timed out
     */
    public T tryPop(long timeout, TimeUnit unit) throws InterruptedException {
        T item = queue.poll(timeout, unit);
        if (item != null) {
            totalPopped.incrementAndGet();
        }
        return item;
    }
    
    /**
     * Returns the current number of elements in the queue.
     */
    public int size() {
        return queue.size();
    }
    
    /**
     * Returns true if the queue is empty.
     */
    public boolean isEmpty() {
        return queue.isEmpty();
    }
    
    /**
     * Returns the queue capacity.
     */
    public int getCapacity() {
        return capacity;
    }
    
    /**
     * Returns the total number of items ever pushed.
     */
    public long getTotalPushed() {
        return totalPushed.get();
    }
    
    /**
     * Returns the total number of items ever popped.
     */
    public long getTotalPopped() {
        return totalPopped.get();
    }
    
    /**
     * Clears the queue.
     */
    public void clear() {
        queue.clear();
    }
}
